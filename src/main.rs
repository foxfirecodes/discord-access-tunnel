mod config;
mod webhook;

use std::{
    io, pin,
    process::{ExitCode, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use tokio::{net::TcpListener, process::Command, task::JoinSet, time::timeout};
use tokio_io_timeout::TimeoutStream;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use config::{Args, Config};
use webhook::Webhook;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_target(false)
        .init();

    let args = match Args::parse_compatible(std::env::args_os()) {
        Ok(args) => args,
        Err(error) => {
            let _ = error.print();
            return if error.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    let result = async { run(Config::try_from(args)?).await }.await;
    if let Err(err) = result {
        error!("{err:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run(config: Config) -> Result<()> {
    let listen = if config.listen.starts_with(':') {
        format!("[::]{}", config.listen)
    } else {
        config.listen.clone()
    };
    let listener = TcpListener::bind(listen).await.context("open listener")?;
    let mut shutdown = pin::pin!(shutdown_signal());

    info!(access_url = config.access_url, "checking Cloudflare Access");
    let access = tokio::select! {
        result = &mut shutdown => return result,
        result = authenticate_access(&config.access_url) => result?,
    };

    let expires = DateTime::from_timestamp(access.expires.as_secs() as i64, 0).map_or_else(
        || access.expires.as_secs().to_string(),
        |time| time.to_rfc3339_opts(SecondsFormat::Secs, true),
    );
    let proxy = Arc::new(Webhook::new(config, access)?);
    info!(listen = %listener.local_addr()?, upstream = %proxy.config.origin,
        routes = proxy.config.routes.iter().map(String::as_str).collect::<Vec<_>>().join(", "),
        session_expires = expires, "relay ready");

    let stop = CancellationToken::new();
    let mut connections = JoinSet::new();
    let result = loop {
        tokio::select! {
            result = &mut shutdown => break result,
            result = listener.accept() => {
                let (stream, _) = result.context("accept connection")?;
                let proxy = Arc::clone(&proxy);
                let stop = stop.clone();
                connections.spawn(async move {
                    let mut stream = TimeoutStream::new(stream);
                    stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let mut connection = pin::pin!(http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        .max_buf_size(16 * 1024)
                        .serve_connection(TokioIo::new(Box::pin(stream)), service_fn(move |request| {
                            let proxy = Arc::clone(&proxy);
                            async move { Ok::<_, std::convert::Infallible>(proxy.serve(request).await) }
                        })));
                    tokio::select! {
                        _ = &mut connection => {}
                        _ = stop.cancelled() => {
                            connection.as_mut().graceful_shutdown();
                            let _ = connection.await;
                        }
                    }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    };
    drop(listener);
    stop.cancel();
    let _ = timeout(Duration::from_secs(10), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    result
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

struct Access {
    token: HeaderValue,
    expires: Duration,
}

async fn authenticate_access(access_url: &str) -> Result<Access> {
    // cloudflared checks its cached session and prompts on stderr if it needs browser login.
    let child = Command::new("cloudflared")
        .args(["access", "login", "--no-verbose", access_url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("start cloudflared Access login (install cloudflared and add it to PATH)")?;
    let output = child
        .wait_with_output()
        .await
        .context("read cloudflared Access login result")?;
    ensure!(
        output.status.success(),
        "cloudflared Access login failed: {}",
        output.status
    );
    parse_access(&output.stdout)
}

fn parse_access(stdout: &[u8]) -> Result<Access> {
    #[derive(Deserialize)]
    struct Claims {
        exp: i64,
    }

    let jwt_error = "cloudflared did not return an Access JWT";
    let token = std::str::from_utf8(stdout).context(jwt_error)?.trim();
    let segments: Vec<_> = token.split('.').collect();
    ensure!(
        segments.len() == 3
            && segments.iter().all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            }),
        "{jwt_error}"
    );
    // Access validates the JWT. Read exp locally to stop sending stale credentials.
    let expiry_error = "cloudflared Access JWT has no valid expiry";
    let claims = URL_SAFE_NO_PAD.decode(segments[1]).context(expiry_error)?;
    let Claims { exp } =
        serde_json::from_slice(&claims).map_err(|_| anyhow::anyhow!(expiry_error))?;
    ensure!(exp > 0, "{expiry_error}");
    let expires = Duration::from_secs(exp as u64);
    ensure!(
        unix_time() < expires,
        "cloudflared returned an expired Access session"
    );
    let mut token = HeaderValue::from_str(token).context(jwt_error)?;
    token.set_sensitive(true);
    Ok(Access { token, expires })
}

fn unix_time() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_expiry_and_marks_the_token_sensitive() {
        let expiry = unix_time().as_secs() + 600;
        let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{expiry}}}"#));
        let token = format!("header.{claims}.signature");
        let access = parse_access(format!("{token}\n").as_bytes()).unwrap();
        assert_eq!(access.token, token);
        assert!(access.token.is_sensitive());
        assert_eq!(access.expires, Duration::from_secs(expiry));
    }

    #[test]
    fn rejects_a_missing_or_expired_token() {
        assert!(parse_access(b"browser sign-in required").is_err());
        let claims = URL_SAFE_NO_PAD.encode(r#"{"exp":1}"#);
        let token = format!("header.{claims}.signature");
        let Err(error) = parse_access(token.as_bytes()) else {
            panic!("accepted expired token")
        };
        assert!(error.to_string().contains("expired Access session"));
    }
}
