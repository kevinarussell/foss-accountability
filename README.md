# foss-accountability (POC)

A FOSS (GPL-3.0-or-later), privacy-focused, opt-in accountability daemon written in Rust. Designed for Linux first and cross-platform by default—no screenshots, no cloud surveillance, and no raw browsing history leaves your machine.

## How It Works (POC)

1. **Privacy Exclusion Gate First:** Excluded domains (banking, password managers, healthcare, work) bypass all inspection, queueing, and logging. Edits to policy/exclusions are logged transparently as a `ConfigChanged` audit event without exposing domain names.
2. **Local DNS Proxy (`127.0.0.1:5353` UDP/TCP):** Forwards allowed queries to your configured upstream resolver while enforcing local blocklists (`block` or `log_only` mode) and queueing domain keyword hits.
3. **Two-Stage Local Classification:**
   - **Stage 1 (Inline, deterministic):** Local hosts/domain lists + Aho-Corasick fast keyword matching.
   - **Stage 2 (Periodic background worker):** Pluggable `Classifier` trait supporting a pure-Rust neural semantic embedding classifier (Candle + `sentence-transformers/all-MiniLM-L6-v2`) with automatic fallback to a zero-dependency context-aware scorer if the model isn't downloaded yet. **Raw text snippets are purged immediately after classification**—only minimal structured metadata survives.
4. **Localhost IPC API (`127.0.0.1:38421`):** Ready for the upcoming cross-browser WebExtension (`/v1/events/page`, `/v1/heartbeat`, `/v1/status`, `/v1/worker/flush`).
5. **Accountability Digests:** Generate a transparent Markdown or JSON summary (`digest`) showing uptime heartbeats, policy changes, and grouped flagged metadata.

## Quickstart

```bash
# Run unit & integration tests
cargo test

# One-command setup: generates config + high-entropy ntfy topic, downloads porn blocklists & neural model, and sends a test ping
cargo run -- setup

# Start the local daemon (uses ~/.config/foss-accountability/config.toml by default)
cargo run -- run
```

Or run against the repo's example config without touching `~/.config`:

```bash
cargo run -- --config examples/config.toml run
```

In another terminal:

```bash
# Test DNS blocking on a synthetic demo domain (returns 0.0.0.0)
dig @127.0.0.1 -p 5353 blocked-demo.example

# Test an excluded banking domain (forwarded cleanly, never logged)
dig @127.0.0.1 -p 5353 chase.com

# Simulate a benign recovery post (queued by Stage 1, dismissed & purged by Stage 2)
cargo run -- --config examples/config.toml simulate-page \
  --domain reddit.com \
  --title "Porn addiction recovery support check-in" \
  --snippet "Sharing therapy and accountability tips for sobriety" \
  --flush

# Simulate an explicit page (flagged with minimal metadata, raw snippet purged)
cargo run -- --config examples/config.toml simulate-page \
  --domain explicit-demo.invalid \
  --title "Watch free porn adult video" \
  --snippet "Uncensored NSFW xxx stream" \
  --flush

# Check live daemon status & view or send the digest
cargo run -- --config examples/config.toml status
cargo run -- --config examples/config.toml digest --hours 24

# Test ntfy delivery (using a Bearer token via env var)
export FOSS_ACCOUNTABILITY_NTFY_TOKEN="tk_your_token_here"
cargo run -- --config examples/config.toml notify-test --topic your-private-topic
cargo run -- --config examples/config.toml digest --hours 24 --send
```

## Browser Extension (Firefox & Chromium MV3)

The companion extension in [extension/](extension/) is 100% vanilla JS/HTML/CSS (zero npm build chain) and talks strictly to the localhost daemon IPC API:

```bash
# Package unpacked builds for both Chromium and Firefox
./extension/build.sh
```

- **Firefox:** Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → select `extension/dist/firefox/manifest.json`.
- **Chromium / Chrome / Brave:** Open `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select `extension/dist/chromium/`.

What the extension does:
- Syncs excluded domains and trigger keywords from the local daemon (`GET /v1/policy/client`) and sends 1-minute extension heartbeats (`POST /v1/heartbeat`).
- Skips excluded domains before inspecting the DOM, never reads `<input>` / `<textarea>` / password fields, and only attaches a scrubbed snippet when a Stage 1 keyword triggers locally.
- Displays a calm, opt-in **"Pause & Reflect"** countdown overlay on blocked domains (configurable via `[friction] pause_seconds`).

## Linux `systemd` User Service & DNS Setup

Install and run the daemon automatically on login via `systemd --user`:

```bash
./packaging/linux/install-user-service.sh
```

To route system DNS through the local listener (`127.0.0.1:5353`) on `systemd-resolved` (and cleanly revert anytime):

```bash
./packaging/linux/resolved-dns.sh status
sudo ./packaging/linux/resolved-dns.sh enable
sudo ./packaging/linux/resolved-dns.sh disable
```

## Pi-hole v6 Sidecar (Bare-Metal & Docker)

Monitor opted-in devices across your entire LAN (phones, iOS, tablets, TVs) while keeping roommates/guests 100% private via Pi-hole v6 Groups and per-client filtering:

- **Guided setup wizard (bare-metal or Docker):**
  ```bash
  foss-accountability pihole-setup
  ```
  Authenticates against Pi-hole v6 (`/api/auth`), creates the dedicated `accountability` group, pushes the porn blocklists (`oisd-nsfw`, `stevenblack-porn`) into that group, triggers Gravity, lets you pick *only your own devices* from active LAN clients, and saves your App Password (`chmod 600 ~/.config/foss-accountability/pihole.password`).
- **Tamper-evidence:** Audits Pi-hole's DNS blocking toggle, `accountability` group status, attached blocklists, and client assignments—logging any tampering straight into your `ntfy` digest.
- **Bare-metal systemd unit:** [packaging/linux/foss-accountability-pihole.service](packaging/linux/foss-accountability-pihole.service)
- **Docker Compose stack:** [packaging/docker/Dockerfile](packaging/docker/Dockerfile) & [packaging/docker/docker-compose.pihole.yml](packaging/docker/docker-compose.pihole.yml)

## Android Control Plane

See [android/README.md](android/README.md) for the native Kotlin + Jetpack Compose (Material 3) control-plane app:
- Tracks accountability partners' `ntfy` feeds with native Android push notifications via `WorkManager` (zero Google Firebase / FCM).
- Mirrors your own outgoing `ntfy` topic and connects directly to your Linux desktop or Pi-hole sidecar over Tailscale/LAN.

## License

GNU General Public License v3.0 or later ([LICENSE](LICENSE)).
