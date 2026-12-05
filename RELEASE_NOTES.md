# Release v0.3.3 — Boot persistence: firewall fully armed at startup

Text prepared for the GitHub Release ("Releases → Draft a new release →
copy this into the description").

## The problem this release fixes

Users reported it exactly: after rebooting the Mac,

- PF came back **disabled** (macOS does not remember `pfctl -e`);
- the block table came back **empty** — even with 4655 FireHOL entries saved,
  nothing was blocking until you opened the TUI and pressed `P`.

That meant a custom script with `pfctl -E` and manual work after every boot.
Not anymore.

## What v0.3.3 does

`sudo pf-tui --install` now installs a **LaunchDaemon**
(`/Library/LaunchDaemons/br.pftui.boot.plist`) that runs `pf-tui --boot` as
root every time the Mac starts:

1. reloads the rules (`pfctl -f /etc/pf.conf`);
2. enables the firewall (`pfctl -e`);
3. bulk-imports the **entire blocklist** (one `pfctl -T add -f` process —
   thousands of addresses, including FireHOL) into `<pfpanel_block>`;
4. imports the whitelist into `<pfpanel_allow>`;
5. writes a report to `/var/log/pf-tui-boot.log`.

By the time you log in, the firewall is **active and blocking**, before any
TUI is opened. If you had your own boot script with `pfctl -E`, the daemon
replaces it — you can remove it.

## Extras in this release

- **`I` on the Dashboard**: install/repair the boot daemon with one keypress
  (confirmation dialog explains exactly what is written, where);
- **Dashboard "Boot" line**: `automático (daemon)` / `PARCIAL — aperte 'I'` /
  `ausente — aperte 'I'`, so the persistence state is visible at a glance;
- **auto-apply on startup**: opening the TUI as root with pending entries
  applies them immediately;
- new F1 help section and F2 glossary entries explaining all of this.

## Upgrade notes

- Run `sudo pf-tui --install -y` once after building — it re-writes the
  anchor, imports the blocklist and installs the boot daemon.
- No configuration changes; existing blocklist, history and profiles keep
  working as-is.

## Full history

See [CHANGELOG.md](CHANGELOG.md) for every version since 0.1.0.
