# Discord Access Tunnel

Forward signed Discord webhook requests to an HTTPS app protected by
Cloudflare Access. The relay runs locally. `cloudflared` handles browser sign-in
and the relay sends the resulting application JWT in `CF-Access-Token`.
[Cloudflare Access CLI documentation](https://developers.cloudflare.com/cloudflare-one/tutorials/cli/)

## Run the relay

Install Rust 1.88 or later and `cloudflared`. Copy the **Public Key** for your
Discord application from its Developer Portal settings.

```sh
cargo run -- \
  --endpoint https://app.example.com/hooks/events \
  --discord-public-key YOUR_DISCORD_APPLICATION_PUBLIC_KEY
```

On each startup, `cloudflared` checks Access and reuses a valid session. If
you need to sign in, it opens your browser and prints a sign-in link in the
terminal. The relay waits for Access before logging `relay ready`.

Point your public tunnel at `http://127.0.0.1:8787`. For a temporary hostname,
run this command in a second terminal.
[Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

```sh
cloudflared tunnel --url http://127.0.0.1:8787
```

Use the tunnel's public HTTPS URL followed by `/hooks/events` as Discord's
**Webhook Events URL**. The upstream receives the same path and handles the
signed PING and events. Discord expects an empty `204` within three seconds
for event webhooks.
[Discord webhook event documentation](https://docs.discord.com/developers/events/webhook-events)

## Configuration

| Flag | Purpose |
| --- | --- |
| `--endpoint` | Full HTTPS URL of a single protected webhook endpoint. |
| `--discord-public-key` | Required 64-character hex Ed25519 public key from the Discord application. |
| `--access-url` | Same-origin URL that `cloudflared` uses for sign-in. Defaults to `--endpoint`, or the root with `--origin`. |
| `--origin` | HTTPS origin of the protected app. Use with `--signed-route` as an alternative to `--endpoint`. |
| `--signed-route` | Exact POST path. Repeat for multiple routes. Paths use letters, digits, `-`, `_`, `.`, `~`, and `/`. |
| `--listen` | Local HTTP listen address. Defaults to `127.0.0.1:8787`. |
| `--max-signature-age` | Allowed timestamp skew in either direction. Defaults to `5m`. |
| `--upstream-timeout` | Upstream deadline measured from request arrival. Defaults to `2.5s`. |

With `--origin` and `--signed-route`, set `--access-url` to a protected URL if
Access leaves the root public. Every route in one relay run must accept the
same Cloudflare Access application token and use the same Discord application
public key. Run a separate relay on a different local port for each distinct
Access application or Discord key.
[Cloudflare Access application paths](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/app-paths/)

## Request handling

The relay accepts signed POSTs on the configured paths without query strings.
It verifies the Discord signature over the original timestamp and body, then
forwards those bytes and the signature headers to the configured origin. The
upstream app handles Discord payloads and duplicate deliveries. Requests and
responses are capped at 1 MiB each, and upstream redirects return `502`.

The relay keeps its copy of the Access JWT in memory. `cloudflared` manages
its own credential cache. The relay logs each handled request's outcome and
the upstream `CF-Ray` when present. Credential headers, query strings, and
bodies are excluded from the relay's logs.

## Troubleshooting

Run `curl -i https://tunnel.example.com/hooks/events` with your public webhook
URL. A `405` and `Allow: POST` confirm the tunnel reached the configured relay
path. A `204` on Discord's signed PING confirms the upstream handled it.

| Relay result | What to check |
| --- | --- |
| `unknown_route` | Compare the Discord URL to the configured paths, including any trailing slash. |
| `access_login_required`, `session_expired` | Restart the relay to sign in again and leave the public tunnel running. For a login redirect, check that `--access-url` points at the Access app protecting the webhook. |
| `upstream_dns_error`, `upstream_connect_error`, `upstream_tls_error` | Check the upstream hostname, connectivity, and TLS certificate, respectively. |
| `upstream_timeout` | Check upstream latency. Discord gives event webhooks three seconds total. |
| `upstream_redirect` | Check that the upstream handles POST on the exact path without redirecting. |
