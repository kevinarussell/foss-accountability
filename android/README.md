# foss-accountability Android Control Plane

Native **Kotlin + Jetpack Compose (Material 3)** Android app serving as the central accountability control plane—100% FOSS with **zero Google Firebase / FCM dependencies** (F-Droid & GrapheneOS friendly).

## Features (v0.1 Scaffold)

- **Partners Tab:** Subscribe to one or more partners' high-entropy `ntfy` topics (paste `https://ntfy.sh/fa-...` or a self-hosted URL + optional Bearer token) and view their live **All Clear / Items to Review** status cards and digest history.
- **Native Android Push Notifications (No `ntfy` App Required):**
  - `WorkManager` (`DigestSyncWorker`) syncs every 15 minutes in the background and raises native Android notifications for unseen partner digests.
  - Separate channels: **Accountability Alerts** (high priority, heads-up) vs. **All-Clear Check-ins** (quiet low priority).
- **My Feed Tab (Full Transparency):**
  - Mirror everything posted to your own outgoing `ntfy` topic so you always see 100% of what your partner sees.
  - Optionally connect directly to your Linux desktop or Pi-hole sidecar daemon over Tailscale/LAN (`GET /v1/status`, `GET /v1/events/recent`, one-tap **Flush Stage 2 & Purge Queue**).

## Building

Requires Android SDK (`compileSdk 35`, `build-tools`) and JDK 17+:

```bash
cd android
gradle assembleDebug
# Or install directly onto a USB-connected phone:
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Roadmap

1. **UnifiedPush** distributor support for instant zero-battery-drain push wakeups (with `WorkManager` polling as the built-in zero-dependency fallback).
2. **QR code pairing** from `foss-accountability setup` to add partner topics in one scan.
3. **On-device Android `VpnService` DNS filter** sharing `crates/core` via UniFFI for standalone mobile porn blocking even off-LAN.
