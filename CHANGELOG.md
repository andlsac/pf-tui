# Changelog

All notable changes to this project are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/).

## [0.4.4] — the `/` search really captures the keyboard now

### Fixed
- **Global shortcuts fired during the map's `/` search**: typing "mullvad"
  jumped to the Logs tab on `m`, and worse — `q` **quit the app** and `r`
  triggered a refresh mid-word. The v0.4.3 fix covered digits 1-7 only; now
  the map (`M`) captures ALL keys before the global handlers. While a search
  is open, every letter becomes text. Outside the search, `q`/`r`/`?` still
  work inside the map, `Ctrl-C` always quits, and the `d` panel keeps its
  typed dialog. `Tab` no longer switches tabs while the map is open — leave
  with `M` or `Esc` (search first, then the map).
- Regression test simulates the exact scenario: typing "mullvad" letter by
  letter must change nothing but the search text (32 tests pass).

## [0.4.3] — The list now TELLS you what you blocked (+ pause, + command panel)

### Added
- **The "Avaliação" column stops lying**: after you press `b`, the connection
  line turns **"bloqueado" in red** (IP painted red too), and the panel title
  counts how many blocked connections are listed. `pendente` (saved but not
  applied — e.g. TUI without root) and `exceção` (whitelist) also show.
  Blocking state has priority over the port heuristic — the user's decisions
  outrank the guesswork. Works for CIDRs too: `8.8.8.0/24` in the table marks
  a connection to `8.8.8.8`.
- **`p` — pause the "ao vivo"**: freezes the Apps list and the map (no more
  re-sorting while you're trying to select a line to block). `p` again
  resumes; `r` forces a refresh.
- **`d`/Enter — IP panel with a typed command dialog**: full info (PTR,
  country, service, current block state) plus a command bar where you type
  the action and press Enter — no letters to memorize:
  `bloquear` (save + apply), `desbloquear` (un-apply only, stays saved),
  `remover` (delete from blocklist AND unblock — nothing left behind),
  `exceção` (never block again; removed from the other lists). Accent is
  optional (`excecao` works) and prefixes work too (`des` + Enter). A live
  hint shows what Enter will execute. Available in the Apps list (`d`,
  Enter), the map (Enter on an IP line) and shows up in the detail popup.
- **Map keys for decisions**: `u` unblocks the selected IP (table only),
  `D` removes it for good (blocklist + table), Enter on an IP line opens the
  command panel. The map title shows the blocked count.

### Fixed
- **Digits 1-7 stole the map search**: typing an IP into `/` switched tabs
  mid-word (`200.1.2.3` → tab 2 → tab 2 → ...). The 1-7 shortcut now stays
  silent while a text field is active.
- Map status now honors CIDR entries (a connection inside `1.2.3.0/24` shows
  as blocked, same rule as the list).

## [0.4.2] — Anchor fix: the blocklist actually blocks now

### Fixed
- **CRITICAL — the whole blocklist had no effect**: the installer added
  `load anchor "pf.panel"` to `/etc/pf.conf` but never the **call**
  `anchor "pf.panel"`. The rules were loaded, yet no packet was ever
  evaluated by them. `--install` now writes both lines (validated with
  `pfctl -n -f` before touching the real `pf.conf`) and repairs existing
  configs that have only one of the two.
- **Table operations hit the wrong table**: every `pfctl -t` call
  (add/delete/flush/show, whitelist, boot import, snapshot export) targeted
  the *global* table instead of the anchor's (`pfctl -a pf.panel -t ...`).
  The dashboard's "N ativos" now counts the table the rules actually read.
- **"Anchor: instalado" could be a lie**: `anchor_installed()` checked file
  existence only. It now requires `pfctl -s rules` to show the
  `anchor "pf.panel"` call; without root it honestly reports
  "não instalado". `pf-tui --boot` logs the same check in
  `/var/log/pf-tui-boot.log`.
- **Reserved ranges are never blocked anymore** (`0/8`, `10/8`,
  `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `224/3` —
  several ship in firehol_level1, and `192.168.0.0/16` takes the router,
  DNS and the whole LAN down once the rules are enforced). They are:
  refused at add time, filtered from bulk/boot imports, kept out of `U`
  downloads, and **removed from an already-saved blocklist** on the next
  launch (with a toast telling you how many left).
- **Logs tab**: `2>/dev/null` was passed to `tcpdump` as an argument — an
  invalid capture filter — so snapshot reading always failed. Removed.

## [0.4.1] — Map UX: collapsed tree, search, full live line

### Changed
- **The tree opens fully collapsed**: pressing `M` shows one summary line per
  app — connection count, destinations, live count, country codes and the
  **executable path** (via `ps -o comm=`) — instead of the whole tree at once.
- **`Enter` opens/closes** the selected app; on a domain node it opens/closes
  its IPs. `→` expands and `←` collapses the selected node. `A` expands
  everything, `a` collapses back to one line per app. State resets each time
  you enter the map.

### Added
- **Search (`/`)**: filters the whole tree in real time as you type, matching
  app name, IP, domain/PTR, country code and port/service (case-insensitive).
  While a filter is active the tree opens fully and the parent App (and
  domain) node of every hit is kept for context; the title shows
  `n of m lines`. `Enter` fixes the filter, `Esc` (or Esc again) clears it.
- **Full live line for every IP**: the IP row now shows
  `IP (resolved PTR name) · :port (service) · last HH:MM · country` all at
  once, plus the ● live marker — no extra keys needed to know where a
  connection goes.
- **Executable path** in the connection details popup (`Enter` in the Apps
  list) and in the collapsed app summary line in the map.
- `B` (block whole app) and `W` (block app except selected IP) now operate on
  the **complete** tree, so a collapsed app can still be blocked in one stroke.

## [0.4.0] — Connections map (Little Snitch-style tree)

### Added
- **Connections map (`M` in the Apps tab)**: the list view becomes a
  navigable tree **App › domain › IP**, like Little Snitch's per-app
  connection history. Each node shows an **activity bar** proportional to the
  number of observed connections, and every IP row shows its status
  (`✕ blocked` in `<pfpanel_block>`, `✓ allowed` in the whitelist, `· neutral`)
  plus a **● live** marker when the connection is active in the current
  `lsof` snapshot.
- The tree merges the live snapshot with the **persistent history**
  (`history.jsonl`): connections that already closed still appear, so the map
  answers "who has this app been talking to, and how often?" across days.
- IPs are grouped by **registrable domain** derived from their reverse DNS
  (PTR) names — `www.apple.com` and `captive.apple.com` collapse under
  `apple.com`. IPs without a PTR record land in "(no name)" (or "(sem nome)" /
  "(ohne Namen)").
- **`Enter` collapses/expands** any App or domain node; the state is kept
  while the view is open.
- **`x` toggle on an IP row** (Little Snitch-style switch): neutral →
  **allow** (whitelist `<pfpanel_allow>`) → back to neutral; on a blocked IP
  it asks for confirmation before removing the block.
- Map-aware variants of the block actions: `b` blocks the selected IP,
  `B` blocks every non-local destination IP of the selected app, `W` blocks
  the whole app except the selected IP, `K` kills active connections,
  `d` resolves the name, `w` opens the whois-style report.
- New module `src/map.rs` with unit tests (aggregation, domain grouping,
  status marking, collapsing); F1 help, per-tab footer, glossary and the three
  READMEs document the view (including its honest limits: counters count
  observed connections, not packets/bytes).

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
