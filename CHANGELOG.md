# Changelog

All notable changes to this project are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/).

## [0.3.3] — Boot persistence: firewall fully armed at startup

### Added
- **Boot daemon (LaunchDaemon)**: `--install` now also installs
  `/Library/LaunchDaemons/br.pftui.boot.plist`, which runs `pf-tui --boot` as
  root every time the Mac starts. Fixes the two macOS gaps that made blocks
  disappear after reboot:
  1. the enabled state of PF (`pfctl -e`) does not survive a reboot;
  2. the `<pfpanel_block>` table starts empty — the anchor loads the *rules*,
     but nothing imported the saved addresses.
  The daemon fixes both: enables PF **and** bulk-imports the whole blocklist
  (FireHOL included) plus the whitelist, before any TUI is opened. Report log:
  `/var/log/pf-tui-boot.log`. Users no longer need a custom `pfctl -E` script.
- **`I` key on the Dashboard**: installs (or repairs) the boot daemon with one
  keypress, with a confirmation dialog explaining exactly what will be written;
  non-root runs get a clear explanation instead of a silent failure.
- **`--boot` CLI flag**: headless boot routine — `pfctl -f /etc/pf.conf`,
  `pfctl -e`, bulk table import (`pfctl -T add -f`, one process for thousands
  of addresses). Never fails the boot; everything is logged.
- **Dashboard "Boot" line**: shows the persistence state at a glance —
  `automático (daemon)` / `PARCIAL — aperte 'I'` / `ausente — aperte 'I'` —
  with a plain-language explanation of each state.
- **Auto-apply on startup**: opening the TUI as root with pending entries
  (more saved than active) applies them immediately — no more pressing `P`
  after every boot.
- New help section "PERSISTÊNCIA NO BOOT" (F1), Dashboard glossary entry
  (F2) and a "PERSISTÊNCIA" group in the quick guide.

### Changed
- `--uninstall` also removes the boot daemon (blocklist file is kept).

## [0.3.2] — WHOIS-style IP report

### Added
- **`w` — deep IP report (whois-style)**, available in the DNS tab and in the
  Apps tab (with the selected connection's IP pre-filled):
  - Local context first: in blocklist? whitelisted? ACTIVE connections right
    now (`k` kills them from the report);
  - PTR (reverse DNS) of the IP;
  - Country from the offline geo database;
  - WHOIS/RDAP registry data: NetRange/CIDR, NetName, organization, registry
    country, ASN origin, abuse e-mail, registration dates. Uses the native
    macOS `whois` command, with automatic fallback to RDAP (JSON over HTTPS);
  - A plain-language usage guide (private IPs, CIDR vs IP, abuse reporting);
  - Domains are resolved first; private IPs skip the lookup with a notice.
- The report popup is scrollable (`j/k`, `PgUp/PgDn`); **all** info popups
  now scroll.

### Changed
- Header always shows the running version (`pf-tui v0.3.2`) to make stale
  binaries obvious when debugging key bindings.

## [0.3.1] — Redesign: space, charts, speed

### Added
- Redesigned, airier layout: one breathing line between Dashboard panels;
- Dashboard **traffic sparkline** (samples of active PF states) and
  **"Top apps" bar chart** (from the persistent history);
- Logs tab **red sparkline** of block events per time window;
- `m` — jump to the Logs tab from any tab;
- `v` — cycle auto-refresh speed 5s → 2s → 1s → 5s (Dashboard, Apps, Logs).

### Changed
- Anchor upgraded to v2 with the `<pfpanel_allow>` whitelist
  (`pass` rules before `block`); automatic migration on first run with sudo,
  validated with `pfctl -n -f` before touching pf.conf.

## [0.3.0] — The big feature release

### Added
- `k` in the Apps tab: kill the ACTIVE connections of the selected IP
  (`pfctl -k`) — PF rules only stop new sessions; `k` cuts the current ones;
- Service names per port (443=https, 53=dns, 5353=mdns…);
- Offline IP→country geolocation (`update-geoip.sh`, ~368k ranges,
  ip-location-db/GeoLite2) with a Country column in the Apps tab and `g` to
  reload the database;
- Logs tab: real PF block events from `/var/log/pflog` (tcpdump), plus a
  **persistent per-app history** (`history.jsonl`, last 5000 lines) with
  first-connection markers (`*`) and **CSV export** (`E`);
- Full configuration snapshot/restore (`S`/`R` on the Dashboard);
- Whitelist management (`x` on Blocklist, `W` on Apps): block an entire app
  while keeping one domain as an exception;
- Blocklist profiles (`o`): save/load/delete named sets ("Home / Work /
  Travel");
- Public blocklist updater (`U`): FireHOL `level1` download with preview diff
  — applied only after explicit confirmation; removable by filtering
  `list:firehol_level1`;
- First-connection alerts (on-screen flag + optional macOS notification via
  `osascript`, toggle with `n`);
- DNS leak test (`L` in the DNS tab): system resolvers (`scutil --dns`),
  who is talking on port 53, and an explanation of what PF can and cannot
  filter about DNS.

## [0.2.x] — Safety ratings and in-app education

### Added
- Apps tab **Rating** column (System / Local / Normal / Attention heuristic);
- DNS lookups labeled forward (A/AAAA) and reverse (PTR), including an
  explicit "no reverse record" explanation;
- Per-tab glossary (`i`/F2) with concrete examples for every column, state
  and term;
- Full help (`?`/F1) with sections: what this is, the tabs, how to
  block/unblock, exceptions, profiles, snapshots, logs, notifications,
  country data, all keys;
- Welcome help on first run (empty blocklist);
- Description bar under the tabs; Dashboard quick guide grouped by goal
  (BLOCK / KILL / UNBLOCK / SAFETY / AUDIT).

## [0.1.x] — Initial release

### Added
- Persistent blocklist in the `<pfpanel_block>` PF table via `pfctl`, with
  origin (manual/domain/app), date and live status per entry;
- Anchor installer (`--install`) writing `/etc/pf.anchors/pf.panel` and the
  `load anchor` line into `/etc/pf.conf` (with backup, `pfctl -n` validation,
  `com.apple` ordering), plus `--uninstall`;
- Wiretap-style Apps tab: per-process remote connections via `lsof -i`, block
  IP (`b`) and block app (`B`) keys;
- DNS tab with forward/reverse lookup and block from result list;
- Dashboard with PF status, counters, active states (`pfctl -ss`,
  auto-refresh) and rules (`pfctl -sr`);
- Search/filter, confirmation popups and clear error messages when pfctl/lsof
  are unavailable (e.g. without root);
- Demo mode without root (`--store`).
