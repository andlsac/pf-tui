# Release v0.4.3 — the list now TELLS you what you blocked (+ pause + command panel)

Text prepared for the GitHub Release ("Releases → Draft a new release →
copy this into the description").

## What v0.4.3 adds

**The #1 usability complaint**: you pressed `b`, the entry showed up in the
Blocklist tab, the PF table had it — but the Apps list kept saying
"normal" on that very connection. Fixed: after `b`, the line itself turns
**"bloqueado" in red** (IP painted red too) and the panel title counts the
blocked connections. "pendente" (saved, not applied) and "exceção"
(whitelist) show as well, and CIDRs count — a connection to `8.8.8.8` with
`8.8.8.0/24` in the table is marked blocked. Your decisions now outrank the
port heuristic in the "Avaliação" column.

**`p` — pause the live view.** The Apps list and the map keep refreshing and
re-sorting; try to select a line to block and it walks away from you. `p`
freezes everything (nothing refreshes, nothing re-sorts) so you can act on
the exact line you're looking at. `p` again resumes; `r` forces a refresh.

**The `d`/Enter IP panel with a typed command dialog.** All the info about
the destination (PTR, country, service, current block state) plus a command
bar at the bottom: type the action — `bloquear`, `desbloquear`,
`remover`, `exceção` — and press Enter. No letters to memorize; accents are
optional (`excecao` works) and prefixes work (`des` + Enter). A live hint
shows what Enter will execute while you type.

The difference between the last two:

- `desbloquear` only takes the IP out of the PF table — it stays **saved**
  in the blocklist (a temporary lift; `P` in tab 2 re-applies);
- `remover` deletes it from the blocklist **and** unblocks — nothing left
  behind (the full undo of a `b`);
- `exceção` puts it in the whitelist — never blocked again, and out of the
  other lists (can't be both).

**Decision keys in the map (tree)**: `u` unblocks the selected IP,
`D` removes it for good, and `Enter` on an IP line opens the same command
panel. Every IP row already showed ✕ bloqueado / ✓ permitido — the tree
title now counts the blocked ones too.

**Bug fix: digits 1-7 were stealing the map search.** Typing `200.1.2.3`
into `/` switched tabs mid-word (the 2 switched to tab 2, the 3 to tab 3…).
The 1-7 shortcut now stays silent while a text field is active.

Verified end-to-end with a fake `pfctl` + `lsof` harness: press `b` → the
line goes red → `d` + "desbloquear" + Enter → the table loses the IP, the
store keeps it → "remover" + Enter → store loses it too → "bloquear" →
everything back. Unit tests: 31 passing (CIDR coverage, command matching,
ip_state precedence). UI test: 31/31 checks passing (pyte terminal
emulation).

## Upgrade

```bash
git pull && cargo build --release
# or download the source tarball and build as usual
```

Your blocklist, exceptions, profiles, history and snapshots are untouched
(same paths as 0.4.2).
