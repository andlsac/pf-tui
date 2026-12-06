# pf-tui — a terminal UI panel for the macOS PF firewall

**Languages / Idiomas / Sprachen:** 🇺🇸 **English** · [🇧🇷 Português](README.pt-BR.md) · [🇩🇪 Deutsch](README.de.md)

`pf-tui` is a Rust terminal user interface (TUI, built with [ratatui](https://ratatui.rs))
for managing the macOS **PF** firewall visually, inside the terminal. Instead of
memorizing `pfctl` incantations, you see everything on one screen: what is
blocked, whether the block is live in the PF table, whether it targets an IP or
a whole network, which app and domain the connection came from — with search,
filters, context-aware help and confirmation dialogs before anything destructive.

## Highlights

- **Persistent blocklist** stored in the PF table `<pfpanel_block>` via `pfctl`,
  with per-entry origin (manual, domain, app), date and **live status**
  (active in table / pending).
- **Boot persistence**: a LaunchDaemon installed by `--install` (or the `I` key)
  enables the firewall and applies the **entire blocklist automatically when
  the Mac starts** — blocks survive reboots with no manual steps and no
  external scripts.
- **Anchor installer** (`pf-tui --install`) that creates
  `/etc/pf.anchors/pf.panel`, wires it into `/etc/pf.conf` (with backup) and
  reloads PF — your blocks survive reboots.
- **Apps tab** (Wiretap-style monitor): every remote connection grouped by
  process via `lsof`, with remote IP, service name, connection state, reverse
  DNS, **country** (offline geo-IP) and a safety rating. Block an IP (`b`),
  block an entire app (`B`), or block everything *except* one domain (`W`).
- **Connections map** (`M` in the Apps tab): a Little Snitch-style tree —
  **App › domain › IP** — that opens **fully collapsed** (one summary line per
  app; `Enter` opens it) with activity bars, per-IP status (`✕ blocked` /
  `✓ allowed`), a live marker (●), allow/block toggles (`x`) and a real-time
  **`/` search**. It merges the live snapshot with the persistent history, so
  "what has this app been talking to?" survives closed connections and reboots.
- **Instant cut**: `k` kills the *established* connections of the selected IP
  right now (`pfctl -k`) — PF rules only stop *new* sessions.
- **Full whois-style IP report** (`w`): DNS, registry owner (WHOIS/RDAP),
  network range, country, abuse contact and local context — see
  [The `w` IP report](#the-w-ip-report-whois-style).
- **Live Logs tab**: real PF block events from `/var/log/pflog`, a red
  sparkline of blocks per time window, and a **persistent per-app history**
  with CSV export.
- **Whitelist** (`<pfpanel_allow>`): addresses that are *never* blocked —
  the `pass` rules come before the `block` rules in the anchor.
- **Profiles** (`o`): save/load whole blocklists as "Home / Work / Travel" sets.
- **Public blocklist updater** (`U`): downloads FireHOL `level1` (known
  malicious IPs) with a **preview diff** — nothing is applied until you confirm.
- **Snapshot / restore** (`S`/`R`): full backup and rollback of the entire
  PF + pf-tui configuration.
- **DNS leak test** (`L`): shows the resolvers configured on your system and
  who is actually talking on port 53 right now.
- **First-connection alerts**: the first time an app talks to an IP it has
  never contacted before, pf-tui flags it (and can send a macOS notification).
- **Everything explained in-app**: `?`/F1 opens the full help, `i`/F2 opens a
  per-tab glossary, and a description bar under the tabs tells you what the
  current tab does and which keys matter.

## Why PF + LuLu + Wiretap complement each other

| Layer | Tool | What it blocks |
|---|---|---|
| Packets (network) | **PF / pf-tui** | IPs, networks (CIDR), ports — system-wide |
| Socket (application) | **LuLu** | Specific apps making outbound connections |
| Per-process observation | **Wiretap / pf-tui Apps tab** | Shows which app connects to which IP |

LuLu has **no official CLI**, so you cannot (in a supported way) script its
rules. pf-tui bridges the practical gap: you monitor connections per app
(like Wiretap does), spot a suspicious destination and block that **IP** in PF
with one keypress — the block applies to every app on the machine.

## Requirements

- macOS 13+ (Intel or Apple Silicon). On Linux most commands degrade
  gracefully, but the tool is designed for macOS `pfctl`.
- Rust stable — `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- Optional native tools used when present: `whois`, `host`, `lsof`, `tcpdump`,
  `curl`, `osascript` (all ship with macOS).

## Building

```bash
cargo build --release
# binary: target/release/pf-tui
```

## Installing (persistent blocks)

```bash
sudo ./target/release/pf-tui --install        # reviews the plan, asks [y/N]
sudo ./target/release/pf-tui --install -y     # apply without asking
```

The installer:

1. Creates `/etc/pf.anchors/pf.panel` with:
   ```
   table <pfpanel_block> persist
   table <pfpanel_allow> persist
   # WHITELIST — wins over the blocks below (pass before block, with quick)
   pass out log quick to <pfpanel_allow>
   pass in  log quick from <pfpanel_allow>
   # Blocks outbound/inbound traffic for the table IPs
   block drop out log quick from any to <pfpanel_block>
   block drop in  log quick from <pfpanel_block> to any
   ```
   (keyword order follows the pf.conf grammar: direction *before* `log`);
   the syntax is validated with `pfctl -n -f` **before** `/etc/pf.conf` is
   touched — if pfctl rejects it, nothing else is modified;
2. Backs up `/etc/pf.conf` to `/etc/pf.conf.pf-tui.bak` (only if it does not
   already exist);
3. Inserts `load anchor "pf.panel" from "/etc/pf.anchors/pf.panel"` **and**
   the call `anchor "pf.panel"` before the `com.apple` anchor (so the `quick`
   rules win). Both lines are validated with `pfctl -n -f` before the real
   `pf.conf` is touched. Without the *call* line the rules are loaded but
   never evaluated — fixed in v0.4.2;
4. Runs `pfctl -f /etc/pf.conf` and `pfctl -e`;
5. Imports the addresses saved in `/etc/pf.panel/blocklist.json` into the table;
6. Installs the **boot daemon** (LaunchDaemon, see below) so everything above
   is re-applied automatically at every startup.

Migration: if you previously installed the old anchor (no whitelist), running
v0.3.1+ with `sudo` upgrades the anchor automatically (validated with
`pfctl -n` before reloading).

Uninstall (keeps your blocklist file): `sudo pf-tui --uninstall`.

## Boot persistence (blocks that survive a reboot)

By default, macOS forgets two things every time it starts:

1. PF comes back **disabled** — the enabled state (`pfctl -e`) is not saved;
2. the `<pfpanel_block>` table comes back **empty** — the anchor loads the
   *rules*, but nothing re-imports the saved addresses.

pf-tui fixes this with a boot daemon. `pf-tui --install` (or the `I` key on
the Dashboard) writes `/Library/LaunchDaemons/br.pftui.boot.plist`, which runs
`sudo pf-tui --boot` as root at every startup:

```bash
sudo pf-tui --boot    # run manually: enable PF + bulk-import blocklist + whitelist
```

The `--boot` routine loads the rules, enables PF and imports the **whole
blocklist in one shot** (`pfctl -T add -f` — a single process handles
thousands of addresses, FireHOL included). A report of every boot is appended
to `/var/log/pf-tui-boot.log`. If you had your own boot script with `pfctl -E`,
the daemon replaces it — you can remove the script.

The Dashboard shows the persistence state in the **Boot** line:
`automático (daemon)` (green), `PARCIAL — aperte 'I'` (yellow, rules persist
but PF/table don't arm at boot) or `ausente — aperte 'I'` (red).

## Usage

```bash
sudo pf-tui                 # full interface (pfctl requires root)
pf-tui --store path.json    # demo/no-root mode: edits the blocklist without applying
```

### Global keys

| Key | Action |
|---|---|
| `Tab` / `Shift+Tab` | switch tab (keys **1–7** jump directly) |
| `?` or `F1` | **full help** (scrollable with `j/k`, closes with Esc) |
| `i` or `F2` | **glossary of the current tab**: what every column, state and term means, with examples |
| `m` | **jump to the Logs tab** from anywhere |
| `v` | **speed up auto-refresh**: 5s → 2s → 1s → 5s (Dashboard, Apps and Logs) |
| `r` | refresh everything (PF, states, rules, apps) |
| `I` (Dashboard) | **install the boot daemon**: PF + blocklist automatic at startup |
| `q` (or `Ctrl+C`) | quit |

### Tab 1 — Dashboard

PF status (`pfctl -s info`), counters, whitelist exceptions and active states
(`pfctl -ss`, auto-refresh), plus **two charts**: the **"Traffic" sparkline**
(each bar is one sample of active states; bars suddenly rising = something new
started talking on the network) and the **"Top apps" bar chart** (apps with the
most connections recorded in the history). Keys: `e` toggles the firewall,
`f` flushes the block table, **`S` creates a snapshot** (full backup),
**`R` restores the latest snapshot**, **`I` installs the boot daemon**
(persistence), `n` toggles macOS notifications, `m` jumps to Logs,
`v` speeds up sampling, `j/k` navigates states.

<img width="4355" height="2740" alt="Screenshot_2026_12-06_12-05-23" src="https://github.com/user-attachments/assets/7e37957f-cb76-4f1d-a810-89f5cd77ec1b" />

### Tab 2 — Blocklist

Table of entries. Keys: `a` add (IP, CIDR or **domain** — resolved
automatically), `d` remove, `p` apply the selected entry to the PF table,
`P` apply all, `u` remove from the table only (keeps it in the file),
`D` re-resolve all saved domains, `/` filter, `Enter` details (origin, date,
type, PTR, country). Extra features:

- **`o` profiles** — save the current blocklist under a name (`s`), apply
  another profile (`Enter`, replaces the list with confirmation), delete (`x`).
  Ideal for "Home / Work / Travel" sets;
- **`U` update from public source** — downloads `firehol_level1` (known
  malicious IPs from FireHOL) and opens a **preview**: shows how many IPs are
  new and only applies them after you confirm. Undo by filtering
  `list:firehol_level1` and removing;
- **`x` exceptions** — manage the `<pfpanel_allow>` whitelist: addresses that
  are **never** blocked (in the anchor the `pass` rules come before `block`).

<img width="2163" height="2743" alt="Screenshot_2026_12-06_12-06-09" src="https://github.com/user-attachments/assets/5c2040d7-0cee-4c40-9ca3-9d1cdebdbc4c" />


### Tab 3 — Apps (Wiretap-style monitor)

Remote connections per process, auto-refreshed (`v` changes the interval:
5s/2s/1s). Columns: App, PID, **Country** (offline), Remote destination,
**Service** (443=https, 53=dns, 5353=mdns…), State, **Name (PTR)**, Rating,
W (exception marker). The **Rating column now shows YOUR decisions first**:
after you press `b`, the line turns **"bloqueado" (blocked) in red** (and the
panel title counts them); "pendente" = saved but not applied; "exceção" =
whitelisted. CIDRs count too: `8.8.8.0/24` in the table marks a connection
to `8.8.8.8`. Keys:

- `b` blocks the destination IP of the selected connection (origin tag:
  `app:AppName`);
- `B` blocks **all** destination IPs of the app (LAN ignored);
- **`W` blocks the whole app EXCEPT the selected IP** — the chosen IP becomes
  a whitelist exception. Typical use: block an app's telemetry that shares a
  CDN with its real service;
- **`k` kills the ACTIVE connections** of the selected IP (`pfctl -k`): PF
  rules stop *new* sessions; `k` kills the ones already open (both
  directions). Combine `b` + `k` for an immediate and complete block;
- **`p` pauses the live updates** — the list freezes (nothing refreshes or
  re-sorts) while you line up the row you want to act on; `p` resumes;
- **`d`/`Enter` opens the IP panel with a TYPED command dialog**: all the
  info (PTR, country, service, current block state) plus a command bar where
  you type the action and press Enter — no letters to memorize:
  `bloquear` (save + apply) · `desbloquear` (un-apply only, stays saved) ·
  `remover` (delete from blocklist AND unblock) · `exceção` (never blocked
  again). Accents optional, prefixes work (`des` + Enter);
- **`w` opens the full WHOIS-style IP report** (same as in the DNS tab, with
  the selected connection's IP already filled in);
- `g` reloads the country database; navigation: `j`/`↓` down, `↑`/`h` up
  (`k` is now the kill-connection key).

<img width="2166" height="2681" alt="Screenshot_2026_12-06_12-06-32" src="https://github.com/user-attachments/assets/b5e2036b-927f-43f4-8d28-e651d82d175d" />

**Connections map (`M`)** — press `M` and the list becomes a tree that starts
**fully collapsed**: each app is one summary line; `Enter` opens it.

```text
▸ Safari        14 ██████████████  14 connections · 5 destination(s) · 3 live · US,BR,DE · /Applications/Safari.app/…/Safari
▸ mDNSResponder  6 ██████          6 connections · 2 destination(s) · 6 live
▸ Droppy         2 ████            2 connections · 1 destination(s)
```

`Enter` on an app reveals its destinations (grouped by registrable domain from
reverse DNS), and `Enter` on a domain reveals the individual IPs. Each IP row
shows everything at once — **IP + resolved name (PTR) + port/service + country
+ last seen**, with a ● *live* marker when the app is talking to it right now:

```text
▾ Safari        14 …
  ▾ apple.com    9 ██████  9 connections · 2 IP(s)
      17.253.144.10 (time.apple.com)  6 ████  :443 (https) · last 10:00 · US · live
      17.57.144.10    3 ███   :123 (ntp) · last 09:41 · US
```

**Search: `/`** filters the whole tree in real time as you type — by app name,
IP, domain, country code or service. While searching the tree opens fully and
the parent App node of every hit is kept for context ("12 of 47 lines" in the
title); `Enter` fixes the filter, `Esc` clears it and closes the search.
`A` expands everything, `a` collapses back to one line per app, `←`/`→`
collapse/expand the selected node. `B` and `W` still see every IP of the app
even while it is collapsed.

The tree merges the **live** snapshot (● *live*) with the **persistent
history** (`history.jsonl`), so it keeps growing even for connections that
already closed. Every IP row shows the decision you made: **✕ blocked** (an
entry in the table — CIDRs count), **✓ allowed** or neutral; the map title
counts how many are blocked. On an IP row:

- `b`/`B`/`W`/`k`/`d`/`w` work exactly like in the list (`B`/`W` see every
  IP of the app even while collapsed);
- **`u` unblocks** the IP (removes it from the PF table only; stays saved in
  the blocklist — `D` wipes it);
- **`D` removes for good** — deletes from the blocklist AND unblocks (the
  complete undo of a `b`);
- **`Enter`/`d` opens the IP panel with the typed command dialog** — type
  `bloquear`/`desbloquear`/`remover`/`exceção` and Enter runs it;
- `x` toggles **allow (whitelist) ↔ unblock** like Little Snitch's switches;
- **`p` pauses the live updates** (the tree freezes while you pick a line).

Honest limits: the counters count *observed connections*, not
packets/bytes, and domain grouping depends on reverse DNS — IPs without a PTR
record land in "(no name)".

**Geolocation (Country column)** — fully offline. Run once:

```bash
./update-geoip.sh            # user: writes to ~/.config/pf-panel/
sudo ./update-geoip.sh       # root: writes to /etc/pf.panel/
```

The CSVs (GeoLite2 redistributed by the [ip-location-db](https://github.com/sapics/ip-location-db)
project) contain ~368k IPv4 + IPv6 ranges. Without the database the column
shows `—` and everything else keeps working.

<img width="4335" height="2693" alt="Screenshot_2026_12-06_12-07-27" src="https://github.com/user-attachments/assets/f2bc94b5-4fa4-4961-9b8b-d1b91f8449ae" />


### Tab 4 — DNS & the `w` IP report

Type a domain or IP and press `Enter`: shows A/AAAA + PTR; `↑/↓` selects,
`b` blocks the selected IP, `Esc` clears.

**`w` opens the full report (whois-style)** — everything discoverable about
the IP at once, in a scrollable popup (`j/k` or `PgUp/PgDn`):

1. **Local context**: whether the IP is already in your blocklist, whether it
   is whitelisted, and whether it has ACTIVE connections right now (`k` kills);
2. **IP DNS**: PTR (reverse name);
3. **Country** (offline database from `update-geoip.sh`);
4. **WHOIS/RDAP (registry owner)**: Organization (`GOOGLE`, `Cloudflare`…),
   `NetRange`/`CIDR` (to block the whole network in tab 2), registry country,
   **abuse e-mail** (to REPORT the IP), registration dates. Uses the native
   macOS `whois` command; if it fails it falls back to **RDAP** (the official
   JSON-over-HTTPS protocol) — there is always a second chance;
5. **Usage guide**: private IPs are not blocklisted; CIDR blocks the whole
   network; abuse contact is for reporting.

A domain instead of an IP? The report resolves the domain first and details
its first IP. Private IPs (10.x, 192.168.x, 127.x) are flagged and skip the
lookup.

**`L` opens the DNS leak test**: (1) resolvers configured on the system
(`scutil --dns`) — if one appears that you did not configure, that is a leak;
(2) who is talking on port 53 right now; (3) an important note: PF blocks
connections, not DNS queries — to filter resolution itself, pair pf-tui with a
filtering resolver (NextDNS / Pi-hole).

<img width="4367" height="2689" alt="Screenshot_2026_12-06_12-08-12" src="https://github.com/user-attachments/assets/3f67c045-2881-4f33-8224-0b2d12a19aa3" />


### Tab 5 — Logs

Three sections:

- **Red sparkline (top)**: block events per time window — a rising bar means
  PF is dropping packets right now (`v` changes the window);
- **PF log (pflog)**: the **REAL** blocks your rules have fired, read from
  `/var/log/pflog` via tcpdump (needs sudo + PF enabled). Shows the difference
  between "the rule exists" and "the rule actually shot someone down";
- **Per-app history**: everything the Apps tab observed, **written to file**
  (`history.jsonl`, last 5000 lines) — answers "who did this app talk to"
  even after the connection closed and vanished from lsof. `*` (yellow) marks
  the **first time** for each app→IP pair (first-connection alert).
  **`E` exports everything to CSV** at `~/pf-tui-historic-<date>.csv`.

  <img width="4338" height="2731" alt="Screenshot_2026_12-06_12-08-39" src="https://github.com/user-attachments/assets/c206359e-594e-4fb5-aaf1-eeb2d293c432" />


### Tab 6 — Rules

Output of `pfctl -sr` with scrolling (`j/k`, `PgUp/PgDn`); the syntax
(including the whitelist) is explained in the glossary.

<img width="2153" height="2689" alt="Screenshot_2026_12-06_12-09-03" src="https://github.com/user-attachments/assets/bd0b8739-bb98-4088-8016-31c61565e21e" />


### Tab 7 — LuLu

Detects the LuLu app and lists its rule/state files (read-only) plus an
explanation of how the two tools divide the work.

### Life cycle of a blocklist entry

- On add: saved to the JSON file **and** applied to the table immediately;
- Status **active** = present in the `<pfpanel_block>` table right now;
- Status **pending** = saved in the file but not applied — `p`/`P` applies;
- Status **exception** = in the `<pfpanel_allow>` whitelist (never blocked);
- Without the anchor installed the table is volatile. Install the anchor for
  real persistence.

## Security model ("what can this tool do to my system?")

- **All PF manipulation goes through `pfctl`** — no direct kernel access, no
  packet filter code of its own;
- **Validated before applied**: any change to `/etc/pf.conf` is first checked
  with `pfctl -n -f` (dry-run). A syntax error aborts the change — nothing is
  half-written;
- **Backups first**: `/etc/pf.conf` is backed up before the first edit;
  snapshots (`S`) bundle tables, rules and anchor for a full rollback (`R`);
- **Destructive operations always ask**: removing entries, flushing the
  table, disabling the firewall and restoring a snapshot all show a
  confirmation dialog;
- **Public blocklists are previewed**: the FireHOL download is shown as a diff
  (how many new IPs) and only enters your table after explicit confirmation;
- **No telemetry, no network calls of its own** except when you explicitly
  trigger them (FireHOL update, WHOIS/RDAP report, geo-IP download script);
- **Root only where needed**: without sudo the UI still runs (blocklist
  editing works) but read-only PF operations report the permission error
  clearly instead of failing silently.

## Technical notes

- DNS uses the native macOS `host` command; lookups run on a separate thread
  with an `mpsc` channel — the UI never freezes during a resolution;
- The pflog view and the live stream use the native macOS `tcpdump`;
- Notifications use `osascript` (`display notification`), only when enabled;
- The public blocklist is downloaded with `curl` on a separate thread; nothing
  is applied without preview confirmation;
- Everything ships as a single static Rust binary; state lives in
  `/etc/pf.panel/` (root) or `~/.config/pf-panel/` (demo mode).

## Known limitations

- `pfctl -s info` / `-ss` / pflog require root; without it the tool operates
  in blocklist-only mode;
- The Apps tab shows connections with a remote destination (LISTEN and UDP
  without a remote endpoint are discarded);
- LuLu integration is read-only (LuLu has no official CLI);
- PF does not block by process — "blocking an app" means blocking its IPs
  (`W` lets you keep exceptions inside that);
- Geolocation is country-level (a GeoLite2 redistribution), not city-level.

## Troubleshooting

| Symptom | What to check |
|---|---|
| A key "does nothing" | The header shows the running version (`pf-tui v0.4.3`). Make sure the binary you launched is the freshly built one. |
| Permission errors everywhere | Run with `sudo` — `pfctl` requires root. |
| Blocks vanish after reboot | Run `sudo pf-tui --install` once (installs the boot daemon) or press `I` on the Dashboard; check `/var/log/pf-tui-boot.log`. |
| Country column shows `—` | Run `./update-geoip.sh` once, then press `g` in the Apps tab. |
| Apps tab is empty | `lsof` found no remote connections; try generating traffic and press `r`. |
| Logs tab empty | Requires sudo, PF enabled and at least one logged block event. |

## Releases

All changes are documented in [CHANGELOG.md](CHANGELOG.md). Summary:

- **v0.4.1** — map UX overhaul: the tree now opens **fully collapsed** (one
  summary line per app — connections, destinations, live count, countries and
  the executable path; `Enter` opens it), a **`/` search** filters the tree in
  real time by app/IP/domain/country/service, and every IP row shows the full
  live picture: IP + resolved name + port/service + country + last seen. The
  connection details popup (`Enter` in the list) now shows the app's
  **executable path**.
- **v0.4.0** — connections map (`M` in the Apps tab): Little Snitch-style
  tree App › domain › IP with activity bars, per-IP allow/block toggles and a
  live marker, merging the live snapshot with the persistent history.
- **v0.3.3** — boot persistence: LaunchDaemon + `pf-tui --boot` enable the
  firewall and apply the whole blocklist automatically at every startup;
  Dashboard "Boot" line + `I` key to install/repair; auto-apply on TUI start.
- **v0.3.2** — WHOIS-style IP report (`w`): DNS + registry owner + abuse
  contact + local context in one scrollable popup; all info popups scrollable.
- **v0.3.1** — redesigned, airier layout; traffic sparkline + top-apps chart;
  `m` jumps to Logs; `v` speeds up refresh (5s/2s/1s); anchor upgraded with
  whitelist support.
- **v0.3.0** — kill connections (`k`), service names, offline country column,
  Logs tab with persistent history + CSV export, snapshot/restore, whitelist,
  profiles, FireHOL blocklist updater with preview, first-connection alerts,
  DNS leak test.
- **v0.2.x** — Apps tab with ratings, DNS forward/reverse labels, per-tab
  glossaries, full help, contextual warnings.
- **v0.1.x** — initial release: persistent blocklist, anchor installer,
  Dashboard, DNS tab, confirmations.

## Code structure

```
src/
  main.rs      CLI (--install/--uninstall/--store) and terminal setup
  app.rs       state, key handling, actions (extension points)
  ui.rs        ratatui rendering (7 tabs + popups + help/glossary)
  pf.rs        pfctl wrappers (block/allow tables, kill, states, rules)
  blocklist.rs persistent JSON store of entries
  apps.rs      per-process connection snapshot (lsof) + port services
  lookup.rs    DNS forward/reverse via `host` + system resolvers
  geo.rs       offline IP→country geolocation (CSVs from update-geoip.sh)
  whois.rs     WHOIS/RDAP deep IP report (`w`)
  logs.rs      pflog: snapshot + live stream via tcpdump
  history.rs   JSONL history, known.json (alerts), CSV export, config
  profiles.rs  blocklist profiles (profiles.json)
  backup.rs    full snapshot/restore (S/R on the Dashboard)
  boot.rs      boot persistence: LaunchDaemon + --boot (enable PF + bulk import)
  lulu.rs      LuLu detection and file reading
  install.rs   anchor v2 + pf.conf + import + automatic migration
  util.rs      helpers (run commands, validate IP/CIDR)
update-geoip.sh  downloads/updates the offline country database
```

## License

[MIT](LICENSE) — use it, study it, ship it. Provided as-is, without warranty
of any kind.
