#![cfg(unix)]

use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::timeout,
};

#[tokio::test]
async fn access_prompt_is_visible_before_the_relay_is_ready() {
    let scratch = tempfile::tempdir().unwrap();
    let cloudflared = scratch.path().join("cloudflared");
    let gate = scratch.path().join("signed-in");
    fs::write(
        &cloudflared,
        r#"#!/bin/sh
set -eu
test "$*" = 'access login --no-verbose https://app.example.com/hooks/events'
printf 'Browser sign-in required\n' >&2
attempt=0
until test -f "$RELAY_TEST_GATE"; do
    attempt=$((attempt + 1))
    test "$attempt" -lt 100
    sleep .05
done
printf '%s\n' "$RELAY_TEST_JWT"
"#,
    )
    .unwrap();
    fs::set_permissions(&cloudflared, fs::Permissions::from_mode(0o700)).unwrap();

    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{expiry}}}"#));
    let token = format!("header.{claims}.signature");
    let path = env::join_paths(
        std::iter::once(scratch.path().to_owned())
            .chain(env::split_paths(&env::var_os("PATH").unwrap_or_default())),
    )
    .unwrap();
    let mut relay = Command::new(env!("CARGO_BIN_EXE_discord-access-tunnel"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--endpoint",
            "https://app.example.com/hooks/events",
            "--discord-public-key",
            &"a4".repeat(32),
        ])
        .env("PATH", path)
        .env("RELAY_TEST_GATE", &gate)
        .env("RELAY_TEST_JWT", &token)
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut stderr = BufReader::new(relay.stderr.take().unwrap()).lines();
    let checking = timeout(Duration::from_secs(5), stderr.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        checking.contains("checking Cloudflare Access"),
        "{checking}"
    );
    let prompt = timeout(Duration::from_secs(5), stderr.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(prompt, "Browser sign-in required");
    assert!(
        timeout(Duration::from_millis(100), stderr.next_line())
            .await
            .is_err()
    );

    fs::write(gate, "").unwrap();
    let ready = timeout(Duration::from_secs(5), stderr.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        ready.contains("relay ready") && !ready.contains(&token),
        "{ready}"
    );
    relay.kill().await.unwrap();
}
