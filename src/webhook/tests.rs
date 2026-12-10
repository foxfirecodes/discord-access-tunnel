use std::convert::Infallible;

use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_rustls::TlsAcceptor;
use url::Url;

use super::*;

const EVENTS: &str = "/hooks/events";

fn signed(key: &Ed25519KeyPair, body: &[u8], timestamp: u64) -> HeaderMap {
    let timestamp = timestamp.to_string();
    let message = [timestamp.as_bytes(), body].concat();
    let signature = hex::encode(key.sign(&message).as_ref());
    let mut headers = HeaderMap::new();
    headers.insert(TIMESTAMP, HeaderValue::from_str(&timestamp).unwrap());
    headers.insert(SIGNATURE, HeaderValue::from_str(&signature).unwrap());
    headers
}

fn test_proxy(cfg_origin: Url) -> (Webhook, Ed25519KeyPair) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let proxy = Webhook::new(
        Config {
            listen: "127.0.0.1:0".into(),
            origin: cfg_origin,
            access_url: String::new(),
            routes: [
                EVENTS.into(),
                "/redirect".into(),
                "/access".into(),
                "/large".into(),
                "/slow".into(),
            ]
            .into(),
            public_key: key.public_key().as_ref().try_into().unwrap(),
            max_signature_age: Duration::from_secs(300),
            upstream_timeout: Duration::from_millis(2500),
        },
        Access {
            token: HeaderValue::from_static("test-session"),
            expires: unix_time() + Duration::from_secs(600),
        },
    )
    .unwrap();
    (proxy, key)
}

async fn bind_proxy(proxy: Webhook) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = Arc::new(proxy);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let proxy = Arc::clone(&proxy);
            tokio::spawn(http1::Builder::new().serve_connection(
                TokioIo::new(stream),
                service_fn(move |request| {
                    let proxy = Arc::clone(&proxy);
                    async move { Ok::<_, Infallible>(proxy.serve(request).await) }
                }),
            ));
        }
    });
    format!("http://{address}")
}

async fn tls_origin() -> (
    Url,
    reqwest::Certificate,
    mpsc::UnboundedReceiver<(hyper::http::request::Parts, Bytes)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(["127.0.0.1".into()]).unwrap();
    let client_cert = reqwest::Certificate::from_der(cert.der()).unwrap();
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let (requests, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let requests = requests.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(move |request: Request<Incoming>| {
                    let requests = requests.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = body.collect().await.unwrap().to_bytes();
                        let path = parts.uri.path().to_owned();
                        requests.send((parts, body)).unwrap();
                        let mut response = Response::builder().header("cf-ray", "example-ray").header(header::SET_COOKIE, "private-session=test");
                        let mut body = Bytes::new();
                        response = match path.as_str() {
                            "/redirect" => response.status(StatusCode::TEMPORARY_REDIRECT).header(header::LOCATION, "/private"),
                            "/access" => response.status(StatusCode::FOUND).header(header::LOCATION, "https://team.example.com/cdn-cgi/access/login/app?state=private-state"),
                            "/large" => {
                                body = Bytes::from(vec![0; MAX_WEBHOOK_BYTES + 1]);
                                response
                            }
                            "/slow" => {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                response
                            }
                            _ => response.status(StatusCode::NO_CONTENT),
                        };
                        Ok::<_, Infallible>(response.body(Full::new(body)).unwrap())
                    }
                })).await;
            });
        }
    });
    (
        Url::parse(&format!("https://{address}")).unwrap(),
        client_cert,
        received,
    )
}

#[tokio::test]
async fn forwards_signed_bytes_and_only_the_allowed_headers_over_tls() {
    let (origin, cert, mut received) = tls_origin().await;
    let (mut proxy, key) = test_proxy(origin);
    proxy.client = outbound_client()
        .add_root_certificate(cert)
        .build()
        .unwrap();
    let address = bind_proxy(proxy).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let payload = "{ \"type\": 0, \"text\": \"original ☃\" }\n";
    let headers = signed(&key, payload.as_bytes(), unix_time().as_secs());
    let response = client
        .post(format!("{address}{EVENTS}"))
        .headers(headers.clone())
        .header(ACCESS_TOKEN, "caller-token")
        .header(header::AUTHORIZATION, "Bearer caller-token")
        .header(header::COOKIE, "private=value")
        .header("x-forwarded-host", "elsewhere.invalid")
        .header("cf-access-jwt-assertion", "caller-supplied-assertion")
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    assert!(response.bytes().await.unwrap().is_empty());
    let (request, body) = received.recv().await.unwrap();
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.uri, EVENTS);
    assert_eq!(body, payload);
    assert_eq!(request.headers[ACCESS_TOKEN], "test-session");
    assert_eq!(request.headers[header::CONTENT_TYPE], "application/json");
    for name in [TIMESTAMP, SIGNATURE] {
        assert_eq!(request.headers[name], headers[name]);
    }
    for name in [
        "authorization",
        "cookie",
        "x-forwarded-host",
        "cf-access-jwt-assertion",
    ] {
        assert!(request.headers.get(name).is_none());
    }

    for (route, message) in [
        ("/redirect", "upstream returned a redirect\n"),
        ("/access", "upstream returned a redirect\n"),
        ("/large", "could not read upstream response\n"),
    ] {
        let response = client
            .post(format!("{address}{route}"))
            .headers(headers.clone())
            .body(payload)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(response.headers().get(header::LOCATION).is_none());
        assert_eq!(response.text().await.unwrap(), message);
        assert_eq!(received.recv().await.unwrap().0.uri, route);
    }
    assert!(received.try_recv().is_err());
}

#[tokio::test]
async fn rejects_nonliteral_routes_and_unauthenticated_requests() {
    let (mut proxy, key) = test_proxy(Url::parse("https://app.example.com").unwrap());
    proxy.access.expires = unix_time() - Duration::from_secs(1);
    let address = bind_proxy(proxy).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let payload = r#"{"type":0}"#;
    let headers = signed(&key, payload.as_bytes(), unix_time().as_secs());

    for route in [
        "/private",
        "/hooks/%65vents",
        "/hooks/events?",
        "/hooks/events?action=other",
        "/hooks/events/",
    ] {
        let response = client
            .post(format!("{address}{route}"))
            .headers(headers.clone())
            .body(payload)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "accepted {route}");
    }
    let url = format!("{address}{EVENTS}");
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers()[header::ALLOW], "POST");
    let mut duplicate = headers.clone();
    duplicate.append(SIGNATURE, headers[SIGNATURE].clone());
    for (body, headers) in [
        (payload, HeaderMap::new()),
        (payload, duplicate),
        ("tampered", headers.clone()),
        (
            payload,
            signed(&key, payload.as_bytes(), unix_time().as_secs() - 600),
        ),
    ] {
        assert_eq!(
            client
                .post(&url)
                .headers(headers)
                .body(body)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        client
            .post(&url)
            .headers(headers.clone())
            .body(payload)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    let mut stream = TcpStream::connect(address.trim_start_matches("http://"))
        .await
        .unwrap();
    stream.write_all(format!("POST {EVENTS} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n{TIMESTAMP}: {}\r\n{SIGNATURE}: {}\r\n\r\n{:x}\r\n",
        headers[TIMESTAMP].to_str().unwrap(), headers[SIGNATURE].to_str().unwrap(), MAX_WEBHOOK_BYTES + 1).as_bytes()).await.unwrap();
    let mut chunk = vec![b'x'; MAX_WEBHOOK_BYTES + 1];
    chunk.extend_from_slice(b"\r\n0\r\n\r\n");
    let _ = stream.write_all(&chunk).await;
    let _ = stream.shutdown().await;
    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status).await.unwrap();
    assert!(status.starts_with("HTTP/1.1 413"), "{status}");
}

#[tokio::test]
async fn classifies_tls_errors_and_access_redirects() {
    let (origin, cert, _received) = tls_origin().await;
    let err = outbound_client()
        .build()
        .unwrap()
        .get(origin.clone())
        .send()
        .await
        .unwrap_err();
    assert_eq!(upstream_error(&err, "fallback"), "upstream_tls_error");

    let client = outbound_client()
        .add_root_certificate(cert)
        .build()
        .unwrap();
    let response = client
        .get(origin.join("/access").unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(
        upstream_response(response).await.result,
        "access_login_required"
    );
    let response = client
        .get(origin.join("/redirect").unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(
        upstream_response(response).await.result,
        "upstream_redirect"
    );

    let err = client
        .get(origin.join("/slow").unwrap())
        .timeout(Duration::from_millis(100))
        .send()
        .await
        .unwrap_err();
    assert_eq!(upstream_error(&err, "fallback"), "upstream_timeout");
}
