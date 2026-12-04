# Release v0.3.2 — WHOIS-style IP report

Text prepared for the GitHub Release ("Releases → Draft a new release →
copy this into the description").

## The headline feature

The DNS resolver is now a **complete IP report, whois-style**. Press `w` in
the DNS tab (or in the Apps tab, with the selected connection's IP already
filled in) and get everything discoverable about that IP in one scrollable
report:

1. **Local context** — is the IP already in your blocklist? Is it whitelisted?
   Does it have ACTIVE connections right now? (press `k` to kill them)
2. **DNS** — PTR reverse name of the IP (or A/AAAA first, if you typed a
   domain — the report resolves it and details its first IP)
3. **Country** — from the offline geo database (`update-geoip.sh`)
4. **WHOIS/RDAP** — the registry owner: NetRange/CIDR (block the whole network
   from tab 2), NetName, Organization, registry country, ASN, **abuse
   e-mail** (to report the IP) and registration dates. Uses the native macOS
   `whois` command with automatic fallback to RDAP (JSON over HTTPS)
5. **Usage guide** — private IPs are flagged and skip the lookup; CIDR blocks
   the whole network; the abuse contact is for reporting

The report popup scrolls (`j/k`, `PgUp/PgDn`) — and all other info popups
scroll now too. The header always shows the running version, so a stale
binary can never fake "the key doesn't work" again.

## Upgrade notes

- Build with `cargo build --release` and run `sudo pf-tui --install` only if
  you are coming from ≤ 0.2.x (the anchor gains whitelist support; the
  migration is automatic and validated before anything is written).
- No configuration file changes; your existing blocklist, history and
  profiles keep working as-is.

## Full history

See [CHANGELOG.md](CHANGELOG.md) for every version since 0.1.0.

## Verification

- `cargo build --release` — clean, no warnings
- pty smoke tests: tabs, help (F1), glossary (F2) on all 7 tabs, DNS
  resolution (8.8.8.8 → dns.google), popups scrolling
