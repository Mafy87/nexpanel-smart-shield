# Smart Anti-Restream Shield — NexPanel Module (API 2)

Official NexPanel module (`id: smart_shield`, `v1.0.0`) providing ultra-fast (`<5ms`) real-time anti-restream & line-sharing protection using NexPanel's `connect` hook and `viewer` events.

## Features
- **Zero-Latency Connect Hook (`POST /connect`)**: All hot-path checks run in memory (`<2ms`, well within NexPanel's 400ms hook budget) with async alert logging — never slows down legitimate viewers.
- **4 Smart Detection Rules**:
  1. **Restream / Bot User-Agents**: Flags `Lavf/`, `FFmpeg`, `Flussonic`, `Astra`, `Xtream`, `XUI`, `O11`, `curl`, `python`, `Go-http-client`, `streamlink`, plus custom keywords.
  2. **Rapid IP Hopping**: Flags lines connecting from `>= N` distinct real viewer IPs within 10 minutes (fully compatible with NexPanel SOCKS5/HTTPS anti-block relays, which preserve the viewer's real IP).
  3. **Rapid Country Hopping**: Flags lines jumping across `> N` countries within 10 minutes.
  4. **Channel Scanners**: Flags lines opening `>= N` distinct channels within 60 seconds.
- **Safe Alert-Only Default**: Starts in **Alert Only** mode so it never blocks legitimate customers by surprise. Enable granular auto-blocking per rule in **System → Modules → Settings**.
- **Per-Line `Shield` Tab & Whitelist**: Inspect recent IPs/countries/alerts right inside **Edit Line → Shield** and whitelist test or monitoring lines in one click.
- **Live Dashboard Widget & 5 Languages (`en`, `ro`, `es`, `de`, `fr`)**: Pure Python 3 standard library, zero external dependencies.

## Setup in NexPanel
1. Install from **System → Modules → Install module** (`https://github.com/Mafy87/nexpanel-smart-shield`).
2. Monitor alerts in **Modules → Smart Shield** or on the **Dashboard widget**.
3. Once happy with the detections, optionally enable **Auto-block restream User-Agents** (and/or IP hopping) in Module Settings.
