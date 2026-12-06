# pf-tui — Terminal-Bedienpanel für die macOS-PF-Firewall

**Languages / Idiomas / Sprachen:** [🇺🇸 English](README.md) · [🇧🇷 Português](README.pt-BR.md) · 🇩🇪 **Deutsch**

`pf-tui` ist eine Terminal-Benutzeroberfläche (TUI, geschrieben in Rust mit
[ratatui](https://ratatui.rs)) zur visuellen Verwaltung der **PF**-Firewall von
macOS – direkt im Terminal. Statt `pfctl`-Sprüche auswendig zu lernen, siehst
du alles auf einem Bildschirm: was blockiert ist, ob der Block in der
PF-Tabelle aktiv ist, ob er eine IP oder ein ganzes Netzwerk betrifft, und von
welcher App bzw. Domäne die Verbindung stammt – mit Suche, Filter und
Bestätigungsdialogen vor jedem destruktiven Vorgang.

## Highlights

- **Persistente Blocklist** in der PF-Tabelle `<pfpanel_block>` via `pfctl`,
  mit Herkunft pro Eintrag (manuell, Domäne, App), Datum und **Live-Status**
  (in Tabelle aktiv / ausstehend);
- **Persistenz beim Start**: Ein LaunchDaemon, installiert von `--install`
  (oder der Taste `I`), aktiviert die Firewall und wendet die **komplette
  Blocklist automatisch beim Mac-Start an** — Blocks überleben den Neustart
  ohne manuelle Schritte und ohne externe Skripte;
- **Anchor-Installer** (`pf-tui --install`): legt `/etc/pf.anchors/pf.panel`
  an, verdrahtet ihn in `/etc/pf.conf` (mit Backup) und lädt PF neu – deine
  Blocks überleben Neustarts;
- **Apps-Tab** (Wiretap-artiger Monitor): alle Remote-Verbindungen gruppiert
  nach Prozess via `lsof`, mit Ziel-IP, Dienstname, Verbindungsstatus,
  Reverse-DNS, **Land** (Offline-Geo-IP) und Sicherheitsbewertung. IP
  blockieren (`b`), ganze App blockieren (`B`) oder alles blockieren
  *außer* einer Domäne (`W`);
- **Verbindungs-Karte** (`M` im Apps-Tab): Baum im Little-Snitch-Stil —
  **App › Domäne › IP** — der **komplett geschlossen** startet (eine
  Zusammenfassungszeile pro App; `Enter` öffnet), mit Aktivitätsbalken, Status
  pro IP (`✕ blockiert` / `✓ erlaubt`), Live-Marker (●), Umschalter
  erlauben/blockieren (`x`) und **`/`-Suche in Echtzeit**. Vereint den
  Live-Snapshot mit dem persistenten Verlauf: „Wohin hat diese App verbunden?“
  überlebt geschlossene Verbindungen und Neustarts;
- **Sofort-Trennung**: `k` beendet die *bestehenden* Verbindungen der
  ausgewählten IP sofort (`pfctl -k`) – PF-Regeln verhindern nur *neue*
  Sitzungen;
- **Vollständiger Whois-artiger IP-Bericht** (`w`): DNS, Registrierungseigentümer
  (WHOIS/RDAP), Netzwerkbereich, Land, Abuse-Kontakt und lokaler Kontext –
  siehe [Der `w`-Bericht (Whois-Stil)](#4-dns--der-w-bericht-whois-stil);
- **Logs-Tab in Echtzeit**: echte PF-Block-Ereignisse aus `/var/log/pflog`,
  rote Sparkline der Blocks pro Zeitfenster und **persistenter App-Verlauf**
  mit CSV-Export;
- **Whitelist** (`<pfpanel_allow>`): Adressen, die *nie* blockiert werden –
  die `pass`-Regeln stehen im Anchor vor den `block`-Regeln;
- **Profile** (`o`): komplette Blocklists als Sets speichern/laden
  („Zuhause / Arbeit / Reise");
- **Öffentliche Blocklist aktualisieren** (`U`): lädt FireHOL `level1`
  (bekannte schädliche IPs) mit **Vorschau-Diff** – nichts wird ohne deine
  Bestätigung übernommen;
- **Snapshot / Wiederherstellen** (`S`/`R`): vollständiges Backup und
  Rollback der gesamten PF- + pf-tui-Konfiguration;
- **DNS-Leak-Test** (`L`): zeigt die im System konfigurierten Resolver und wer
  gerade auf Port 53 kommuniziert;
- **Erstverbindungs-Alarme**: Wenn eine App zum ersten Mal eine IP kontaktiert,
  markiert pf-tui das (und kann eine macOS-Benachrichtigung senden);
- **Alles in der App erklärt**: `?`/F1 öffnet die komplette Hilfe, `i`/F2 das
  Glossar des aktuellen Tabs, und die Beschreibungsleiste unter den Tabs sagt
  dir, was der Tab tut und welche Tasten zählen.

## Warum PF + LuLu + Wiretap sich ergänzen

| Ebene | Werkzeug | Was es blockiert |
|---|---|---|
| Pakete (Netzwerk) | **PF / pf-tui** | IPs, Netzwerke (CIDR), Ports – systemweit |
| Socket (Anwendung) | **LuLu** | Bestimmte Apps bei ausgehenden Verbindungen |
| Prozess-Beobachtung | **Wiretap / pf-tui Apps-Tab** | Zeigt, welche App zu welcher IP verbindet |

LuLu hat **keine offizielle CLI** – seine Regeln lassen sich also nicht (auf
unterstützte Weise) per Skript schreiben. pf-tui schließt die praktische
Lücke: du überwachst Verbindungen pro App (wie Wiretap), entdeckst ein
verdächtiges Ziel und blockierst diese **IP** in PF mit einem Tastendruck –
der Block gilt für jede App auf dem Rechner.

## Voraussetzungen

- macOS 13+ (Intel oder Apple Silicon). Unter Linux degradieren die meisten
  Befehle ohne Fehler, aber das Tool ist für macOS-`pfctl` gebaut;
- Rust (stable) — `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`;
- Optional genutzte Tools (falls vorhanden): `whois`, `host`, `lsof`,
  `tcpdump`, `curl`, `osascript` – alle in macOS enthalten.

## Bauen

```bash
cargo build --release
# Binärdatei: target/release/pf-tui
```

## Installation (persistente Blocks)

```bash
sudo ./target/release/pf-tui --install        # zeigt den Plan, fragt [y/N]
sudo ./target/release/pf-tui --install -y     # ohne Nachfragen anwenden
```

Der Installer:

1. erstellt `/etc/pf.anchors/pf.panel` mit:
   ```
   table <pfpanel_block> persist
   table <pfpanel_allow> persist
   # WHITELIST — gewinnt gegen die Blocks darunter (pass vor block, mit quick)
   pass out log quick to <pfpanel_allow>
   pass in  log quick from <pfpanel_allow>
   # Blockiert aus-/eingehenden Verkehr zu den IPs der Tabelle
   block drop out log quick from any to <pfpanel_block>
   block drop in  log quick from <pfpanel_block> to any
   ```
   (Reihenfolge der Keywords folgt der pf.conf-Grammatik: Richtung *vor*
   `log`); die Syntax wird mit `pfctl -n -f` geprüft, **bevor**
   `/etc/pf.conf` verändert wird – lehnt pfctl ab, wird nichts weiter
   angefasst;
2. sichert `/etc/pf.conf` als `/etc/pf.conf.pf-tui.bak` (nur falls noch
   nicht vorhanden);
3. fügt `load anchor "pf.panel" from "/etc/pf.anchors/pf.panel"` **und**
   den Aufruf `anchor "pf.panel"` vor dem `com.apple`-Anchor ein (damit die
   `quick`-Regeln gewinnen); beide Zeilen werden vorher mit `pfctl -n -f`
   validiert. Ohne die *Aufruf*-Zeile werden die Regeln geladen, aber nie
   ausgewertet — behoben in v0.4.2;
4. führt `pfctl -f /etc/pf.conf` und `pfctl -e` aus;
5. importiert die in `/etc/pf.panel/blocklist.json` gespeicherten Adressen
   in die Tabelle;
6. installiert den **Boot-Daemon** (LaunchDaemon, siehe unten), damit alles
   oben bei jedem Start automatisch wieder angewendet wird.

Migration: hattest du den alten Anchor (ohne Whitelist) installiert, aktualisiert
v0.3.1+ mit `sudo` den Anchor automatisch (geprüft mit `pfctl -n` vor dem
Neuladen).

Deinstallation (behält die Blocklist-Datei): `sudo pf-tui --uninstall`.

## Persistenz beim Start (Blocks, die einen Neustart überleben)

Standardmäßig vergisst macOS bei jedem Start zwei Dinge:

1. PF kommt **deaktiviert** zurück — der Aktivierungszustand (`pfctl -e`)
   wird nicht gespeichert;
2. die Tabelle `<pfpanel_block>` kommt **leer** zurück — der Anchor lädt die
   *Regeln*, aber nichts importiert die gespeicherten Adressen erneut.

pf-tui löst das mit einem Boot-Daemon. `pf-tui --install` (oder die Taste `I`
im Dashboard) schreibt `/Library/LaunchDaemons/br.pftui.boot.plist`, das bei
jedem Start `sudo pf-tui --boot` als root ausführt:

```bash
sudo pf-tui --boot    # manuell: PF aktivieren + Blocklist und Whitelist im Batch importieren
```

Die `--boot`-Routine lädt die Regeln, aktiviert PF und importiert die
**gesamte Blocklist auf einen Schlag** (`pfctl -T add -f` — ein einziger
Prozess schafft Tausende Adressen, FireHOL inklusive). Ein Bericht jedes
Starts landet in `/var/log/pf-tui-boot.log`. Hattest du ein eigenes
Boot-Skript mit `pfctl -E`, ersetzt der Daemon es — das Skript kann weg.

Das Dashboard zeigt den Persistenz-Zustand in der Zeile **Boot**:
`automático (daemon)` (grün), `PARCIAL — aperte 'I'` (gelb, die Regeln
überleben, aber PF/Tabelle rüsten beim Start nicht auf) oder
`ausente — aperte 'I'` (rot).

## Verwendung

```bash
sudo pf-tui                 # volle Oberfläche (pfctl braucht root)
pf-tui --store pfad.json    # Demo-/Ohne-Root-Modus: Blocklist bearbeiten ohne anzuwenden
```

### Globale Tasten

| Taste | Aktion |
|---|---|
| `Tab` / `Shift+Tab` | Tab wechseln (Tasten **1–7** springen direkt) |
| `?` oder `F1` | **komplette Hilfe** (scrollbar mit `j/k`, schließen mit Esc) |
| `i` oder `F2` | **Glossar des aktuellen Tabs**: was jede Spalte, jeder Status und jeder Begriff bedeutet, mit Beispielen |
| `m` | **springt aus jedem Tab zu den Logs (Tab 5)** |
| `v` | **Auto-Refresh beschleunigen**: 5s → 2s → 1s → 5s (Dashboard, Apps und Logs) |
| `r` | alles aktualisieren (PF, Zustände, Regeln, Apps) |
| `I` (Dashboard) | **installiert den Boot-Daemon**: PF + Blocklist automatisch beim Start |
| `q` (oder `Ctrl+C`) | beenden |

### Tab 1 — Dashboard

PF-Status (`pfctl -s info`), Zähler, Whitelist-Ausnahmen und aktive Zustände
(`pfctl -ss`, Auto-Refresh) plus **zwei Diagramme**: die **„Bewegung"-Sparkline**
(jeder Balken ist eine Messung der aktiven Zustände; plötzlich steigende
Balken = etwas Neues spricht im Netz) und das **„Top-Apps"-Balkendiagramm**
(Apps mit den meisten im Verlauf aufgezeichneten Verbindungen). Tasten: `e`
Firewall ein/aus, `f` Tabelle leeren, **`S` Snapshot erstellen** (komplettes
Backup), **`R` neuesten Snapshot wiederherstellen**, **`I` installiert den
Boot-Daemon** (Persistenz), `n` macOS-Benachrichtigungen
ein/aus, `m` zu den Logs springen, `v` Abtastung beschleunigen, `j/k`
Zustände durchblättern.

### Tab 2 — Blocklist

Tabelle der Einträge. Tasten: `a` hinzufügen (IP, CIDR oder **Domäne** – wird
automatisch aufgelöst), `d` entfernen, `p` Eintrag in die PF-Tabelle anwenden,
`P` alle anwenden, `u` nur aus der Tabelle nehmen (bleibt in der Datei),
`D` alle gespeicherten Domänen neu auflösen, `/` filtern, `Enter` Details
(Herkunft, Datum, Typ, PTR, Land). Extras:

- **`o` Profile** — die aktuelle Blocklist unter einem Namen speichern (`s`),
  ein anderes Profil anwenden (`Enter`, ersetzt die Liste nach Bestätigung),
  löschen (`x`). Ideal für „Zuhause / Arbeit / Reise";
- **`U` aus öffentlicher Quelle aktualisieren** — lädt `firehol_level1`
  (bekannte schädliche IPs von FireHOL) und öffnet eine **Vorschau**: zeigt,
  wie viele IPs neu sind, und übernimmt sie erst nach Bestätigung. Rückgängig:
  nach `list:firehol_level1` filtern und entfernen;
- **`x` Ausnahmen** — verwaltet die Whitelist `<pfpanel_allow>`: Adressen, die
  **nie** blockiert werden (im Anchor stehen die `pass`-Regeln vor den
  `block`-Regeln).

### Tab 3 — Apps (Wiretap-artiger Monitor)

Remote-Verbindungen pro Prozess, automatisch aktualisiert (`v` ändert das
Intervall: 5s/2s/1s). Spalten: App, PID, **Land** (offline), Remote-Ziel,
**Dienst** (443=https, 53=dns, 5353=mdns…), Status, **Name (PTR)**, Bewertung,
W (Ausnahme-Marker). Die Spalte **Bewertung zeigt jetzt zuerst DEINE
Entscheidungen**: nach `b` wird die Zeile **„bloqueado“ (blockiert) in Rot**
(und der Titel zählt sie); „pendente“ = gespeichert, nicht angewendet;
„exceção“ = Whitelist. CIDRs zählen ebenfalls. Tasten:

- `b` blockiert die Ziel-IP der ausgewählten Verbindung (Herkunft:
  `app:AppName`);
- `B` blockiert **alle** Ziel-IPs der App (LAN ausgenommen);
- **`W` blockiert die ganze App AUSSER der ausgewählten IP** — die gewählte IP
  wird zur Whitelist-Ausnahme. Typischer Einsatz: Telemetrie einer App
  blockieren, die eine CDN mit ihrem echten Dienst teilt;
- **`k` beendet die AKTIVEN Verbindungen** zur ausgewählten IP (`pfctl -k`):
  PF-Regeln stoppen *neue* Sitzungen; `k` killt die schon offenen (in beide
  Richtungen). Kombiniere `b` + `k` für einen sofortigen, vollständigen Block;
- **`p` pausiert die Live-Ansicht** — Liste und Karte frieren ein (nichts
  aktualisiert/umsortiert sich), solange du die Zeile zum Handeln aussuchst;
- **`d`/`Enter` öffnet das IP-Panel mit TYPING-Dialog**: alle Infos (PTR, Land,
  Dienst, Block-Status) plus eine Befehlszeile — Aktion eintippen und Enter:
  `bloquear` (speichern + anwenden) · `desbloquear` (nur aus der Tabelle) ·
  `remover` (aus der Blocklist löschen UND entsperren) · `exceção` (nie
  wieder blockiert). Akzente optional, Präfixe genügen (`des` + Enter);
- **`w` öffnet den WHOIS-Bericht zur IP** (wie im DNS-Tab, mit der IP der
  ausgewählten Verbindung schon eingetragen);
- `g` lädt die Länderdatenbank neu; Navigation: `j`/`↓` runter, `↑`/`h` hoch
  (`k` ist jetzt die Verbindung-töten-Taste).

**Verbindungs-Karte (`M`)** — `M` drücken und die Liste wird ein Baum, der
**komplett geschlossen** startet: jede App ist eine Zusammenfassungszeile;
`Enter` öffnet sie.

```text
▸ Safari        14 ██████████████  14 Verbindungen · 5 Ziel(e) · 3 live · US,BR,DE · /Applications/Safari.app/…/Safari
▸ mDNSResponder  6 ██████          6 Verbindungen · 2 Ziel(e) · 6 live
▸ Droppy         2 ████            2 Verbindungen · 1 Ziel(e)
```

`Enter` auf einer App zeigt ihre Ziele (gruppiert nach der registrierbaren
Domäne aus dem Reverse-DNS), `Enter` auf einer Domäne die einzelnen IPs. Jede
IP-Zeile zeigt alles auf einmal — **IP + aufgelöster Name (PTR) +
Port/Dienst + Land + zuletzt gesehen**, mit ● *live*, wenn die App gerade
dorthin verbindet:

```text
▾ Safari        14 …
  ▾ apple.com    9 ██████  9 Verbindungen · 2 IP(s)
      17.253.144.10 (time.apple.com)  6 ████  :443 (https) · zuletzt 10:00 · US · live
      17.57.144.10    3 ███   :123 (ntp) · zuletzt 09:41 · US
```

**Suche: `/`** filtert den ganzen Baum in Echtzeit beim Tippen — nach App-Name,
IP, Domäne, Ländercode oder Dienst. Während der Suche öffnet sich der Baum
komplett und der Eltern-App-Knoten jedes Treffers bleibt sichtbar („12 von 47
Zeilen“ im Titel); `Enter` fixiert den Filter, `Esc` löscht ihn und schließt
die Suche. `A` klappt alles auf, `a` zurück zu einer Zeile pro App,
`←`/`→` klappen den gewählten Knoten zu/auf. `B` und `W` sehen weiterhin alle
IPs der App, auch wenn sie geschlossen ist.

Der Baum vereint den **Live**-Snapshot (● *live*) mit dem **persistenten
Verlauf** (`history.jsonl`) — er wächst weiter, auch für Verbindungen, die
schon geschlossen sind. Jede IP-Zeile zeigt deine Entscheidung: **✕
blockiert** (Eintrag in der Tabelle — CIDRs zählen), **✓ erlaubt** oder
neutral; der Karten-Titel zählt die blockierten. Auf einer IP-Zeile:

- `b`/`B`/`W`/`k`/`d`/`w` funktionieren wie in der Liste (`B`/`W` sehen
  alle IPs der App, auch wenn sie geschlossen ist);
- **`u` entsperrt** die IP (nur aus der PF-Tabelle; bleibt in der Blocklist
  gespeichert — `D` wischt sie weg);
- **`D` endgültig entfernen** — löscht aus der Blocklist UND entsperrt (das
  vollständige Undo eines `b`);
- **`Enter`/`d` öffnet das IP-Panel mit dem Tipp-Dialog** —
  `bloquear`/`desbloquear`/`remover`/`exceção` eintippen, Enter führt aus;
- `x` schaltet **erlauben (Whitelist) ↔ entsperren** wie die Schalter in
  Little Snitch;
- **`p` pausiert die Live-Ansicht** (der Baum friert ein, solange du eine
  Zeile wählst).

Ehrliche Grenzen: die Zähler zählen *beobachtete Verbindungen*, keine
Pakete/Bytes; und die Gruppierung nach Domäne hängt am Reverse-DNS — IPs
ohne PTR-Eintrag landen bei „(ohne Namen)“.

**Geolokalisierung (Land-Spalte)** — komplett offline. Einmal ausführen:

```bash
./update-geoip.sh            # Benutzer: schreibt nach ~/.config/pf-panel/
sudo ./update-geoip.sh       # root: schreibt nach /etc/pf.panel/
```

Die CSVs (GeoLite2, weiterverbreitet vom Projekt
[ip-location-db](https://github.com/sapics/ip-location-db)) enthalten ~368k
IPv4- + IPv6-Bereiche. Ohne Datenbank zeigt die Spalte `—`, und alles andere
funktioniert weiter.

### Tab 4 — DNS und der `w`-Bericht (Whois-Stil)

Domäne oder IP eingeben und `Enter`: zeigt A/AAAA + PTR; `↑/↓` wählt aus,
`b` blockiert die gewählte IP, `Esc` leert.

**`w` öffnet den vollständigen Bericht (Whois-Stil)** — alles Auffindbare über
die IP auf einmal, in einem scrollbarfen Popup (`j/k` oder `PgUp/PgDn`):

1. **Lokaler Kontext**: ob die IP schon in deiner Blocklist ist, ob sie auf
   der Whitelist steht und ob sie JETZT aktive Verbindungen hat (`k` killt);
2. **IP-DNS**: PTR (Reverse-Name);
3. **Land** (Offline-Datenbank aus update-geoip.sh);
4. **WHOIS/RDAP (Registrierungseigentümer)**: Organisation (`GOOGLE`,
   `Cloudflare`…), `NetRange`/`CIDR` (um das ganze Netzwerk in Tab 2 zu
   blockieren), Registrierungsland, **Abuse-E-Mail** (um die IP zu MELDEN),
   Registrierungsdaten. Nutzt den nativen macOS-Befehl `whois`; schlägt der
   fehl, fällt es auf **RDAP** zurück (offizielles JSON-über-HTTPS-Protokoll) —
   es gibt immer eine zweite Chance;
5. **Nutzungsanleitung**: private IPs landen nicht in der Blocklist; CIDR
   blockiert das ganze Netzwerk; der Abuse-Kontakt ist für Meldungen.

Eine Domäne statt einer IP? Der Bericht löst die Domäne zuerst auf und
detailiert ihre erste IP. Private IPs (10.x, 192.168.x, 127.x) werden
markiert und verbrauchen keine Abfrage.

**`L` öffnet den DNS-Leak-Test**: (1) im System konfigurierte Resolver
(`scutil --dns`) — taucht dort einer auf, den du nicht eingerichtet hast, ist
das ein Leak; (2) wer gerade auf Port 53 spricht; (3) wichtiger Hinweis: PF
blockiert Verbindungen, keine DNS-Abfragen — um die Auflösung selbst zu
filtern, kombiniere pf-tui mit einem filternden Resolver (NextDNS / Pi-hole).

### Tab 5 — Logs

Drei Abschnitte:

- **Rote Sparkline (oben)**: Block-Ereignisse pro Zeitfenster — steigender
  Balken = PF wirft gerade Pakete weg (`v` ändert das Fenster);
- **PF-Log (pflog)**: die **ECHTEN** Blocks, die deine Regeln gefeuert haben,
  gelesen aus `/var/log/pflog` via tcpdump (braucht sudo + PF aktiv). Zeigt
  den Unterschied zwischen „die Regel existiert" und „die Regel hat wirklich
  jemanden erwischt";
- **App-Verlauf**: alles, was der Apps-Tab gesehen hat, **in eine Datei
  geschrieben** (`history.jsonl`, letzte 5000 Zeilen) — beantwortet „mit wem
  hat diese App gesprochen", auch NACHDEM die Verbindung geschlossen und aus
  lsof verschwunden ist. `*` (gelb) markiert das **erste Mal** für jedes
  App→IP-Paar (Erstverbindungs-Alarm). **`E` exportiert alles als CSV** nach
  `~/pf-tui-verlauf-<datum>.csv`.

### Tab 6 — Regeln

Ausgabe von `pfctl -sr` mit Blättern (`j/k`, `PgUp/PgDn`); die Syntax
(einschließlich der Whitelist) wird im Glossar erklärt.

### Tab 7 — LuLu

Erkennt die LuLu-App und listet ihre Regel-/Statusdateien (nur lesend) plus
eine Erklärung der Arbeitsteilung beider Werkzeuge.

### Lebenszyklus eines Blocklist-Eintrags

- Beim Hinzufügen: wird in die JSON-Datei geschrieben **und** sofort in der
  Tabelle angewendet;
- Status **aktiv** = gerade in der Tabelle `<pfpanel_block>` vorhanden;
- Status **ausstehend** = in der Datei gespeichert, aber nicht angewendet —
  `p`/`P` wendet an;
- Status **Ausnahme** = steht auf der Whitelist `<pfpanel_allow>` (wird nie
  blockiert);
- Ohne installierten Anchor ist die Tabelle flüchtig. Installiere den Anchor
  für echte Persistenz.

## Sicherheitsmodell („was kann dieses Tool mit meinem System anstellen?")

- **Alle PF-Manipulation läuft über `pfctl`** — kein direkter Kernel-Zugriff,
  kein eigener Paketfilter-Code;
- **Geprüft vor dem Anwenden**: Jede Änderung an `/etc/pf.conf` wird zuerst
  mit `pfctl -n -f` (Trockenlauf) validiert. Ein Syntaxfehler bricht die
  Änderung ab — nichts wird halb geschrieben;
- **Zuerst Backup**: `/etc/pf.conf` wird vor der ersten Bearbeitung gesichert;
  Snapshots (`S`) bündeln Tabellen, Regeln und Anchor für einen vollständigen
  Rollback (`R`);
- **Destruktive Operationen fragen immer**: Einträge entfernen, Tabelle
  leeren, Firewall ausschalten und Snapshot wiederherstellen zeigen jeweils
  einen Bestätigungsdialog;
- **Öffentliche Blocklists werden vorgeschaut**: Der FireHOL-Download erscheint
  als Diff (wie viele neue IPs) und kommt erst nach expliziter Bestätigung in
  deine Tabelle;
- **Keine Telemetrie, keine eigenen Netzwerkaufrufe** — außer wenn du sie
  explizit auslöst (FireHOL-Update, WHOIS/RDAP-Bericht, Geo-IP-Skript);
- **Root nur, wo nötig**: Ohne sudo läuft die UI weiter (Blocklist bearbeiten
  funktioniert) und die Nur-Lese-PF-Operationen melden den Berechtigungsfehler
  klar, statt still zu scheitern.

## Technische Notizen

- DNS nutzt den nativen macOS-Befehl `host`; Abfragen laufen in einem
  separaten Thread mit `mpsc`-Kanal — die UI friert nie während einer
  Auflösung ein;
- Die pflog-Ansicht und der Live-Stream nutzen das native macOS-`tcpdump`;
- Benachrichtigungen nutzen `osascript` (`display notification`), nur wenn
  aktiviert;
- Die öffentliche Blocklist wird mit `curl` in einem separaten Thread
  geladen; nichts wird ohne Vorschau-Bestätigung angewendet;
- Alles ergibt eine einzelne statische Rust-Binärdatei; der Zustand liegt in
  `/etc/pf.panel/` (root) oder `~/.config/pf-panel/` (Demo-Modus).

## Bekannte Einschränkungen

- `pfctl -s info` / `-ss` / pflog brauchen root; ohne läuft das Tool im
  Nur-Blocklist-Modus;
- Der Apps-Tab zeigt Verbindungen mit Remote-Ziel (LISTEN und UDP ohne
  Remote-Endpoint werden verworfen);
- Die LuLu-Integration ist nur lesend (LuLu hat keine offizielle CLI);
- PF blockiert nicht pro Prozess — „eine App blockieren" heißt, ihre IPs zu
  blockieren (`W` erlaubt Ausnahmen innerhalb davon);
- Geolokalisierung ist auf Länderebene (GeoLite2-Weiterverbreitung), nicht auf
  Stadtebene.

## Typische Probleme

| Symptom | Was prüfen |
|---|---|
| Eine Taste „macht nichts" | Der Header zeigt die laufende Version (`pf-tui v0.4.3`). Stelle sicher, dass die gestartete Binärdatei die frisch gebaute ist. |
| Überall Berechtigungsfehler | Mit `sudo` starten — pfctl braucht root. |
| Blocks verschwinden nach Neustart | Einmal `sudo pf-tui --install` ausführen (installiert den Boot-Daemon) oder im Dashboard `I` drücken; prüfe `/var/log/pf-tui-boot.log`. |
| Land-Spalte zeigt `—` | Einmal `./update-geoip.sh` ausführen, dann im Apps-Tab `g` drücken. |
| Apps-Tab ist leer | lsof hat keine Remote-Verbindungen gefunden; Traffic erzeugen und `r` drücken. |
| Logs-Tab ist leer | Braucht sudo, PF aktiv und mindestens ein geloggtes Block-Ereignis. |

## Releases

Alle Änderungen stehen in [CHANGELOG.md](CHANGELOG.md). Zusammenfassung:

- **v0.4.1** — Karten-Überarbeitung: der Baum startet jetzt **komplett
  geschlossen** (eine Zusammenfassungszeile pro App — Verbindungen, Ziele,
  Live-Zahl, Länder und Pfad der Programmdatei; `Enter` öffnet), eine
  **`/`-Suche** filtert den Baum in Echtzeit nach App/IP/Domäne/Land/Dienst,
  und jede IP-Zeile zeigt alles: IP + aufgelöster Name + Port/Dienst + Land +
  zuletzt gesehen. Der Detail-Popup (`Enter` in der Liste) zeigt jetzt den
  **Pfad der Programmdatei**.
- **v0.4.0** — Verbindungs-Karte (`M` im Apps-Tab): Baum im Little-Snitch-Stil
  App › Domäne › IP mit Aktivitätsbalken, Erlauben-/Blockier-Umschalter pro IP
  und Live-Marker; vereint Live-Snapshot und persistenten Verlauf.
- **v0.3.3** — Persistenz beim Start: LaunchDaemon + `pf-tui --boot` aktivieren
  die Firewall und wenden die ganze Blocklist bei jedem Start automatisch an;
  „Boot"-Zeile im Dashboard + Taste `I` zum Installieren/Reparieren;
  Auto-Anwenden beim Öffnen der TUI.
- **v0.3.2** — WHOIS-artiger IP-Bericht (`w`): DNS + Registrierungseigentümer +
  Abuse-Kontakt + lokaler Kontext in einem scrollbarfen Popup; alle
  Info-Popups sind scrollbar.
- **v0.3.1** — neu gestaltetes, luftigeres Layout; Bewegungs-Sparkline +
  Top-Apps-Diagramm; `m` springt zu den Logs; `v` beschleunigt den Refresh
  (5s/2s/1s); Anchor mit Whitelist-Unterstützung aktualisiert.
- **v0.3.0** — Verbindungen killen (`k`), Dienstnamen, Offline-Land-Spalte,
  Logs-Tab mit persistentem Verlauf + CSV-Export, Snapshot/Wiederherstellen,
  Whitelist, Profile, FireHOL-Updater mit Vorschau, Erstverbindungs-Alarme,
  DNS-Leak-Test.
- **v0.2.x** — Apps-Tab mit Bewertungen, DNS vorwärts/rückwärts beschriftet,
  Glossare pro Tab, komplette Hilfe, kontextbezogene Hinweise.
- **v0.1.x** — erste Version: persistente Blocklist, Anchor-Installer,
  Dashboard, DNS-Tab, Bestätigungen.

## Code-Struktur

```
src/
  main.rs      CLI (--install/--uninstall/--store) und Terminal-Setup
  app.rs       Zustand, Tastenhandling, Aktionen (Erweiterungspunkte)
  ui.rs        ratatui-Rendering (7 Tabs + Popups + Hilfe/Glossar)
  pf.rs        pfctl-Wrapper (Block/Allow-Tabellen, kill, Zustände, Regeln)
  blocklist.rs persistenter JSON-Speicher der Einträge
  apps.rs      Verbindungs-Snapshot pro Prozess (lsof) + Port-Dienste
  lookup.rs    DNS vorwärts/rückwärts via `host` + System-Resolver
  geo.rs       Offline-Geolokalisierung IP→Land (CSVs aus update-geoip.sh)
  whois.rs     WHOIS/RDAP-Tiefenbericht zur IP (`w`)
  logs.rs      pflog: Snapshot + Live-Stream via tcpdump
  history.rs   JSONL-Verlauf, known.json (Alarme), CSV-Export, Konfiguration
  profiles.rs  Blocklist-Profile (profiles.json)
  backup.rs    vollständiger Snapshot/Restore (S/R im Dashboard)
  boot.rs      Persistenz beim Start: LaunchDaemon + --boot (PF aktivieren + Tabellen importieren)
  lulu.rs      LuLu-Erkennung und Datei-Lesen
  install.rs   Anchor v2 + pf.conf + Import + automatische Migration
  util.rs      Helfer (Befehle ausführen, IP/CIDR validieren)
update-geoip.sh  lädt/aktualisiert die Offline-Länderdatenbank
```

## Lizenz

[MIT](LICENSE) — benutzen, studieren, weitergeben. Liefert wie besehen, ohne
Garantie jeglicher Art.
