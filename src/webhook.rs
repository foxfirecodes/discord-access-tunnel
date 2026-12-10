use std::{error::Error, io, sync::Arc, time::Duration};

use anyhow::Result;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{self, HeaderValue},
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use ring::signature::{ED25519, UnparsedPublicKey};
use tokio::time::{Instant, timeout};
use tracing::info;

use crate::{Access, Config, unix_time};

const TIMESTAMP: &str = "x-signature-timestamp";
const SIGNATURE: &str = "x-signature-ed25519";
const ACCESS_TOKEN: &str = "cf-access-token";
const ACCESS_LOGIN_PATH: &str = "/cdn-cgi/access/login";
const MAX_WEBHOOK_BYTES: usize = 1 << 20;

pub struct Webhook {
    pub config: Config,
    access: Access,
    client: reqwest::Client,
}

type WebhookResponse = Response<Full<Bytes>>;

struct Outcome {
    response: WebhookResponse,
    result: &'static str,
    ray: Option<HeaderValue>,
}

impl Outcome {
    fn reject(status: StatusCode, message: &'static str, result: &'static str) -> Self {
        let mut response = Response::new(Full::new(Bytes::from_static(message.as_bytes())));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        response.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        Self {
            response,
            result,
            ray: None,
        }
    }
}

impl Webhook {
    pub fn new(config: Config, access: Access) -> Result<Self> {
        Ok(Self {
            config,
            access,
            client: outbound_client().build()?,
        })
    }

    pub async fn serve(&self, request: Request<Incoming>) -> WebhookResponse {
        let started = Instant::now();
        let arrival_time = unix_time();
        let (parts, body) = request.into_parts();
        // Discord signs the timestamp and body. Compare the literal request target separately.
        let route = parts
            .uri
            .path_and_query()
            .filter(|_| parts.uri.scheme().is_none() && parts.uri.authority().is_none())
            .and_then(|path| self.config.routes.get(path.as_str()));
        let mut outcome = match route {
            Some(route) => {
                self.forward(&parts, body, route, started, arrival_time)
                    .await
            }
            None => Outcome::reject(
                StatusCode::NOT_FOUND,
                "404 page not found\n",
                "unknown_route",
            ),
        };
        outcome
            .response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        let hint = match outcome.result {
            "unknown_route" => Some("check the Discord URL against the configured routes"),
            "access_login_required" => {
                Some("check the Access login URL and restart the relay to sign in again")
            }
            "session_expired" => {
                Some("restart the relay to sign in again and leave the public tunnel running")
            }
            _ => None,
        };
        info!(method = %parts.method, route = route.map_or("", String::as_str),
            status = outcome.response.status().as_u16(), result = outcome.result,
            upstream_ray = outcome.ray.as_ref().and_then(|ray| ray.to_str().ok()).unwrap_or_default(),
            elapsed_ms = started.elapsed().as_millis() as u64, hint, "webhook request");
        outcome.response
    }

    async fn forward(
        &self,
        parts: &hyper::http::request::Parts,
        body: Incoming,
        route: &str,
        started: Instant,
        arrival_time: Duration,
    ) -> Outcome {
        if parts.method != Method::POST {
            let mut rejected = Outcome::reject(
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed\n",
                "method_not_allowed",
            );
            rejected
                .response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST"));
            return rejected;
        }
        let invalid_signature = || {
            Outcome::reject(
                StatusCode::UNAUTHORIZED,
                "invalid Discord signature\n",
                "invalid_signature",
            )
        };
        let Some((timestamp, signature, decoded)) =
            discord_signature(&parts.headers, arrival_time, self.config.max_signature_age)
        else {
            return invalid_signature();
        };

        let too_large = || {
            Outcome::reject(
                StatusCode::PAYLOAD_TOO_LARGE,
                "webhook body too large\n",
                "request_too_large",
            )
        };
        if parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|size| size.to_str().ok())
            .and_then(|size| size.parse::<u64>().ok())
            .is_some_and(|size| size > MAX_WEBHOOK_BYTES as u64)
        {
            return too_large();
        }
        let body = match timeout(
            Duration::from_secs(5),
            Limited::new(body, MAX_WEBHOOK_BYTES).collect(),
        )
        .await
        {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(err)) if err.is::<LengthLimitError>() => return too_large(),
            _ => {
                return Outcome::reject(
                    StatusCode::BAD_REQUEST,
                    "could not read webhook body\n",
                    "request_read_error",
                );
            }
        };
        let mut signed = Vec::with_capacity(timestamp.len() + body.len());
        signed.extend_from_slice(timestamp.as_bytes());
        signed.extend_from_slice(&body);
        if UnparsedPublicKey::new(&ED25519, self.config.public_key)
            .verify(&signed, &decoded)
            .is_err()
        {
            return invalid_signature();
        }
        if unix_time() >= self.access.expires {
            return Outcome::reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "Cloudflare Access session expired\n",
                "session_expired",
            );
        }

        let request_error =
            |result| Outcome::reject(StatusCode::BAD_GATEWAY, "upstream request failed\n", result);
        let Some(remaining) = self
            .config
            .upstream_timeout
            .checked_sub(started.elapsed())
            .filter(|time| !time.is_zero())
        else {
            return request_error("upstream_timeout");
        };
        let mut target = self.config.origin.clone();
        target.set_path(route);
        let response = self
            .client
            .post(target)
            .timeout(remaining)
            .header(header::CONTENT_TYPE, "application/json")
            .header(TIMESTAMP, timestamp)
            .header(SIGNATURE, signature)
            .header(ACCESS_TOKEN, self.access.token.clone())
            .body(body)
            .send()
            .await;
        let upstream = match response {
            Ok(upstream) => upstream,
            Err(err) => return request_error(upstream_error(&err, "upstream_request_error")),
        };
        let ray = upstream.headers().get("cf-ray").cloned();
        let mut outcome = upstream_response(upstream).await;
        outcome.ray = ray;
        outcome
    }
}

fn outbound_client() -> reqwest::ClientBuilder {
    // The Access token is scoped to the configured HTTPS destination.
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .dns_resolver(Arc::new(DnsResolver))
}

async fn upstream_response(mut upstream: reqwest::Response) -> Outcome {
    let status = upstream.status();
    if status.is_redirection() {
        let access_login = status == StatusCode::FOUND
            && upstream
                .headers()
                .get(header::LOCATION)
                .and_then(|value| upstream.url().join(value.to_str().ok()?).ok())
                .is_some_and(|url| {
                    url.path() == ACCESS_LOGIN_PATH
                        || url
                            .path()
                            .strip_prefix(ACCESS_LOGIN_PATH)
                            .is_some_and(|suffix| suffix.starts_with('/'))
                });
        let result = if access_login {
            "access_login_required"
        } else {
            "upstream_redirect"
        };
        return Outcome::reject(
            StatusCode::BAD_GATEWAY,
            "upstream returned a redirect\n",
            result,
        );
    }
    let response_error = |result| {
        Outcome::reject(
            StatusCode::BAD_GATEWAY,
            "could not read upstream response\n",
            result,
        )
    };
    let mut payload = Vec::new();
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= MAX_WEBHOOK_BYTES - payload.len() => {
                payload.extend_from_slice(&chunk)
            }
            Ok(Some(_)) => return response_error("upstream_response_error"),
            Ok(None) => break,
            Err(err) => return response_error(upstream_error(&err, "upstream_response_error")),
        }
    }

    let mut response = Response::new(Full::new(Bytes::from(payload)));
    *response.status_mut() = status;
    for name in [header::CONTENT_TYPE, header::RETRY_AFTER] {
        if let Some(value) = upstream.headers().get(&name) {
            response.headers_mut().insert(name, value.clone());
        }
    }
    Outcome {
        response,
        result: "forwarded",
        ray: None,
    }
}

struct DnsResolver;

#[derive(Debug, thiserror::Error)]
#[error("DNS lookup failed")]
struct DnsError(#[source] io::Error);

impl Resolve for DnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name.as_str().to_owned(), 0))
                .await
                .map_err(DnsError)?;
            Ok(Box::new(addresses) as Addrs)
        })
    }
}

fn upstream_error(err: &reqwest::Error, fallback: &'static str) -> &'static str {
    if err.is_timeout() {
        return "upstream_timeout";
    }
    let mut cause = err.source();
    while let Some(error) = cause {
        if error.is::<DnsError>() {
            return "upstream_dns_error";
        }
        if error.is::<rustls::Error>() {
            return "upstream_tls_error";
        }
        // io::Error::source can skip the wrapped error itself, including a TLS error.
        cause = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|source| source as &dyn Error)
            .or_else(|| error.source());
    }
    if err.is_connect() {
        "upstream_connect_error"
    } else {
        fallback
    }
}

fn discord_signature(
    headers: &HeaderMap,
    now: Duration,
    max_age: Duration,
) -> Option<(&HeaderValue, &HeaderValue, [u8; 64])> {
    let mut timestamps = headers.get_all(TIMESTAMP).iter();
    let mut signatures = headers.get_all(SIGNATURE).iter();
    let timestamp = timestamps.next()?;
    let signature = signatures.next()?;
    if timestamps.next().is_some() || signatures.next().is_some() {
        return None;
    }
    let text = timestamp.to_str().ok()?;
    let seconds: i64 = text.parse().ok()?;
    if seconds <= 0
        || seconds.to_string() != text
        || now.abs_diff(Duration::from_secs(seconds as u64)) > max_age
    {
        return None;
    }
    let mut decoded = [0; 64];
    hex::decode_to_slice(signature.as_bytes(), &mut decoded).ok()?;
    Some((timestamp, signature, decoded))
}

#[cfg(test)]
mod tests;
