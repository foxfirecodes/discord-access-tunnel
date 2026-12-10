use std::{collections::BTreeSet, ffi::OsString, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use url::Url;

#[derive(Parser)]
#[command(
    about = "Forward signed Discord webhooks to an app protected by Cloudflare Access",
    args_override_self = true
)]
pub struct Args {
    /// Full HTTPS URL of a single protected webhook endpoint
    #[arg(long)]
    endpoint: Option<String>,

    /// HTTPS origin of the protected app (use with --signed-route)
    #[arg(long)]
    origin: Option<String>,

    /// Exact POST path for signed Discord requests (repeatable)
    #[arg(long)]
    signed_route: Vec<String>,

    /// Same-origin URL for Access login (defaults to --endpoint or --origin)
    #[arg(long)]
    access_url: Option<String>,

    /// Discord application's Ed25519 public key (hex)
    #[arg(long)]
    discord_public_key: Option<String>,

    /// Local HTTP listen address
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,

    /// Maximum Discord signature clock skew
    #[arg(long, default_value = "5m", allow_hyphen_values = true, value_parser = positive_duration)]
    max_signature_age: Duration,

    /// Upstream response deadline measured from request arrival
    #[arg(long, default_value = "2.5s", allow_hyphen_values = true, value_parser = positive_duration)]
    upstream_timeout: Duration,
}

pub struct Config {
    pub listen: String,
    pub origin: Url,
    pub access_url: String,
    pub routes: BTreeSet<String>,
    pub public_key: [u8; 32],
    pub max_signature_age: Duration,
    pub upstream_timeout: Duration,
}

impl Args {
    pub fn parse_compatible(args: impl IntoIterator<Item = OsString>) -> Result<Self, clap::Error> {
        // Go's flag parser also accepted a single dash on long options.
        let mut args = args.into_iter();
        let binary = args.next();
        Args::try_parse_from(binary.into_iter().chain(args.map(|arg| {
            if let Some(flag) = arg.to_str().and_then(|value| value.strip_prefix('-'))
                && flag != "h"
                && flag.starts_with(|ch: char| ch.is_ascii_alphabetic())
            {
                return format!("--{flag}").into();
            }
            arg
        })))
    }
}

impl TryFrom<Args> for Config {
    type Error = anyhow::Error;

    fn try_from(args: Args) -> Result<Self> {
        let mut routes = BTreeSet::new();
        for route in args.signed_route {
            ensure!(
                valid_signed_route(&route),
                "--signed-route needs a literal absolute path, such as /hooks/events"
            );
            routes.insert(route);
        }

        let (mut origin, mut access_url) = if let Some(endpoint) =
            args.endpoint.filter(|s| !s.is_empty())
        {
            ensure!(
                args.origin.as_deref().unwrap_or_default().is_empty() && routes.is_empty(),
                "--endpoint cannot be combined with --origin or --signed-route"
            );
            let (url, path) = https_url(&endpoint)
                .filter(|(_, path)| path.is_empty() || valid_signed_route(path))
                .context("--endpoint must be an HTTPS URL with a literal webhook path, such as https://app.example.com/hooks/events")?;
            routes.insert(if path.is_empty() { "/" } else { path }.to_owned());
            let access_url = url.to_string();
            (url, access_url)
        } else {
            ensure!(
                !routes.is_empty(),
                "provide --endpoint or --origin with at least one --signed-route"
            );
            let (url, _) = https_url(args.origin.as_deref().unwrap_or_default())
                .filter(|(_, path)| matches!(*path, "" | "/"))
                .context("--origin must be an HTTPS origin, such as https://app.example.com")?;
            let access_url = url.to_string();
            (url, access_url)
        };
        origin.set_path("/");

        if let Some(raw) = args.access_url.filter(|s| !s.is_empty()) {
            let (url, path) = https_url(&raw)
                .filter(|(url, _)| url.host() == origin.host() && url.port() == origin.port())
                .context("--access-url must be an HTTPS URL on the same origin as the upstream")?;
            // Preserve the configured path for cloudflared, including paths Url normalizes.
            access_url = format!("{}{path}", &url[..url::Position::BeforePath]);
        }

        let mut public_key = [0; 32];
        hex::decode_to_slice(args.discord_public_key.unwrap_or_default(), &mut public_key)
            .context("--discord-public-key must contain 64 hex characters")?;

        Ok(Self {
            listen: args.listen,
            origin,
            access_url,
            routes,
            public_key,
            max_signature_age: args.max_signature_age,
            upstream_timeout: args.upstream_timeout,
        })
    }
}

fn https_url(raw: &str) -> Option<(Url, &str)> {
    let (scheme, suffix) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https")
        || raw.contains(['?', '#', '\\'])
        || raw.chars().any(char::is_control)
    {
        return None;
    }
    // Check the raw path before Url can normalize dot segments or encode it.
    let (host, path) = suffix
        .find('/')
        .map_or((suffix, ""), |i| suffix.split_at(i));
    if host.is_empty() || host.contains('@') {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    Some((url, path))
}

fn valid_signed_route(route: &str) -> bool {
    if route == "/" {
        return true;
    }
    let Some(segments) = route.strip_prefix('/') else {
        return false;
    };
    segments
        .strip_suffix('/')
        .unwrap_or(segments)
        .split('/')
        .all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
        })
}

fn positive_duration(input: &str) -> Result<Duration> {
    // Keep Go's compound and fractional duration values, including both microsecond spellings.
    let mut remaining = input.strip_prefix('+').unwrap_or(input);
    let mut nanos = 0_u64;
    while !remaining.is_empty() {
        let end_of_number = remaining
            .find(|ch: char| !ch.is_ascii_digit() && ch != '.')
            .unwrap_or(remaining.len());
        let (number, suffix) = remaining.split_at(end_of_number);
        let end_of_unit = suffix
            .find(|ch: char| ch.is_ascii_digit() || ch == '.')
            .unwrap_or(suffix.len());
        let (unit, rest) = suffix.split_at(end_of_unit);
        let scale = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => bail!("expected a duration such as 2.5s or 1h30m"),
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        ensure!(
            !whole.is_empty() || !fraction.is_empty(),
            "expected a duration such as 2.5s or 1h30m"
        );
        let whole = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>()?
        };
        let fraction = if fraction.is_empty() {
            0
        } else {
            (format!("0.{fraction}").parse::<f64>()? * scale as f64) as u64
        };
        nanos = whole
            .checked_mul(scale)
            .and_then(|whole| whole.checked_add(fraction))
            .and_then(|part| nanos.checked_add(part))
            .context("duration is too large")?;
        remaining = rest;
    }
    ensure!(
        nanos > 0 && nanos <= i64::MAX as u64,
        "duration must be positive and within range"
    );
    Ok(Duration::from_nanos(nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Config> {
        let base = [
            "relay".into(),
            "--discord-public-key".into(),
            "a4".repeat(32).into(),
        ];
        Args::parse_compatible(base.into_iter().chain(args.iter().map(OsString::from)))?.try_into()
    }

    #[test]
    fn endpoint_sets_the_route_and_login_url() {
        let cfg = parse(&["--endpoint", "https://app.example.com:443/hooks/events/"]).unwrap();
        assert_eq!(cfg.origin.as_str(), "https://app.example.com/");
        assert_eq!(cfg.access_url, "https://app.example.com/hooks/events/");
        assert_eq!(cfg.routes, ["/hooks/events/".into()].into());
        assert_eq!(cfg.listen, "127.0.0.1:8787");
        assert_eq!(cfg.upstream_timeout, Duration::from_millis(2500));
        assert_eq!(cfg.max_signature_age, Duration::from_secs(300));
    }

    #[test]
    fn endpoint_without_a_path_uses_root_and_can_override_login() {
        let cfg = parse(&[
            "--endpoint",
            "https://app.example.com",
            "--access-url",
            "https://app.example.com/sign-in",
        ])
        .unwrap();
        assert_eq!(cfg.access_url, "https://app.example.com/sign-in");
        assert_eq!(cfg.routes, ["/".into()].into());
    }

    #[test]
    fn legacy_flags_support_multiple_routes_and_go_durations() {
        let cfg = parse(&[
            "-origin",
            "https://app.example.com",
            "-signed-route=/hooks/events",
            "--signed-route",
            "/hooks/interactions",
            "--access-url",
            "https://app.example.com:443/hooks",
            "--listen",
            "127.0.0.1:9000",
            "--upstream-timeout",
            "1s500ms",
            "--max-signature-age",
            "+1m0.5s",
        ])
        .unwrap();
        assert_eq!(cfg.access_url, "https://app.example.com/hooks");
        assert_eq!(
            cfg.routes,
            ["/hooks/events".into(), "/hooks/interactions".into()].into()
        );
        assert_eq!(cfg.upstream_timeout, Duration::from_millis(1500));
        assert_eq!(cfg.max_signature_age, Duration::from_millis(60_500));
        assert_eq!(cfg.listen, "127.0.0.1:9000");
        let cfg = parse(&[
            "--origin",
            "https://app.example.com",
            "--signed-route",
            "/hooks/events",
        ])
        .unwrap();
        assert_eq!(cfg.access_url, "https://app.example.com/");
    }

    #[test]
    fn rejects_unsafe_destinations_paths_and_conflicting_flags() {
        let base = [
            "--origin",
            "https://app.example.com",
            "--signed-route",
            "/hooks/events",
        ];
        for (flag, value) in [
            ("--origin", "http://app.example.com"),
            ("--origin", "https://app.example.com/hooks"),
            ("--origin", "https://user@app.example.com"),
            ("--access-url", "https://other.example.com/hooks"),
            ("--access-url", "https://app.example.com:8443/hooks"),
            ("--access-url", "https://app.example.com/hooks?token=test"),
            ("--signed-route", "/hooks/../events"),
            ("--signed-route", "/hooks%2fevents"),
            ("--signed-route", "/hooks?event=1"),
            ("--signed-route", "/*"),
            ("--upstream-timeout", "0s"),
            ("--max-signature-age", "0s"),
            ("--discord-public-key", "test"),
            ("--endpoint", "https://app.example.com/hooks"),
        ] {
            let args = [base.as_slice(), &[flag, value]].concat();
            assert!(parse(&args).is_err(), "accepted {flag}={value}");
        }
        for endpoint in [
            "http://app.example.com/hooks",
            "https://app.example.com/hooks/../events",
            "https://app.example.com/hooks%2fevents",
            "https://app.example.com/hooks?event=1",
        ] {
            assert!(
                parse(&["--endpoint", endpoint]).is_err(),
                "accepted {endpoint}"
            );
        }
        assert!(
            parse(&[
                "--endpoint",
                "https://app.example.com/hooks",
                "--signed-route",
                "/other"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "--endpoint",
                "https://app.example.com/hooks",
                "--access-url",
                "https://other.example.com/hooks"
            ])
            .is_err()
        );
    }
}
