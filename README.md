# Aegis IDS Console

A guided, friendly Electron GUI for configuring and (eventually) monitoring
a local Snort IDS instance. Aegis never patches or wraps the Snort binary
itself, and it never regenerates your whole config from scratch - it only
edits the `HOME_NET`/`EXTERNAL_NET` lines and a single block it clearly
marks and owns, backing up the original file first. You can always drop
into "Advanced" mode to edit the exact same file directly.

**Currently targets classic Snort 2.9.x (`snort.conf`)**, since that's what
a standard `apt install snort` on Ubuntu gives you. Snort 3 (`.lua` syntax)
is detected but not yet supported - the wizard will tell you plainly if it
sees Snort 3 rather than silently generating the wrong thing.

This is step one of the larger plan: the setup wizard. The live alert
dashboard (styled after the incident-management reference) is next,
tailing the `alert_fast` log this wizard configures Snort to write.

## Port

Runs on **8095** by default (`AEGIS_PORT` env var to override):

| App | Port |
|---|---|
| Sarasota Intelligence | 8091 |
| Pinellas Intelligence | 8092 |
| Treasure Coast | 8093 |
| Indian River (planned) | 8094 |
| **Aegis IDS Console** | **8095** |

## Requirements

- Node.js 18+
- Snort 2.9.x installed and on `PATH` (`snort -V` should work in a terminal)
- **Linux**: developed and tested here - config expected at
  `/etc/snort/snort.conf`, rules at `/etc/snort/rules/`
- **macOS**: config path detection looks for a Homebrew install
  (`/usr/local/etc/snort/` or `/opt/homebrew/etc/snort/`) - untested so far
- **Windows**: config path detection looks for `C:\Snort\etc\snort.conf` -
  untested so far

Some rule categories (port scanning, exploit signatures, DoS, protocol
anomalies) need actual `.rules` files under `$RULE_PATH` that a bare
`apt install snort` does not include. Get them free from
[snort.org/downloads](https://www.snort.org/downloads) (community ruleset,
no login) or a free registered account (Snort Subscriber Ruleset with a
30-day-delayed free tier). Brute-force detection does **not** need this -
Aegis writes working `local.rules` signatures for that directly.

## Install & run

```bash
cd aegis-ids-console
npm install
npm start
```

`npm start` launches the Electron shell, which boots the local Express
server on port 8095 and opens a window pointed at it. Nothing is exposed
outside `localhost`.

To iterate on just the wizard UI in a regular browser tab (faster reload,
no Electron rebuild):

```bash
npm run server
# then open http://localhost:8095
```

## Project layout

```
aegis-ids-console/
  main.js              Electron main process - creates the window, boots the server
  preload.js            Minimal preload (no privileged APIs exposed yet)
  server/
    index.js            Express app - static file serving + /api/* routes
    snortBridge.js       All Snort/system interaction: detection, interface
                         listing, targeted config edits, validation
                         (snort -T), and file writes
  public/
    index.html
    css/theme.css        Navy/teal/gold theme, matches the Aegis shield art
    js/wizard.js          7-step (6 in Advanced) wizard state machine
```

## How config changes actually work

1. **Detect** reads your real `snort.conf`, extracting the current
   `HOME_NET` and `RULE_PATH` values so the wizard starts from what you
   already have, not a blank slate.
2. **Review** shows the *entire real file* with the proposed edits applied,
   not a from-scratch generation - what you see is exactly what gets
   tested and written.
3. **Validate** writes that exact result to a temp file and runs
   `snort -T -c <file>` against it. Nothing real is touched yet.
4. **Apply** backs up `snort.conf` (and `local.rules`, if brute-force
   detection is enabled) with a timestamp suffix, then writes the same
   targeted edits for real. Re-running the wizard later updates the same
   marked block in place rather than duplicating it.

## Live Monitor

A second tab alongside the setup wizard, showing whether Snort is actually
running and how hard it's working - system-monitor style, same visual
idea as GNOME System Monitor or the Kali dash CPU widget:

- Running/stopped status with PID and uptime
- Rolling CPU% graph of the Snort process (last 60 seconds)
- Rolling memory (RSS) graph
- Rolling network in/out throughput for a selected interface

**Linux-only for now** - it reads `/proc/<pid>/stat`, `/proc/<pid>/status`,
and `/proc/net/dev` directly, all Linux-specific. macOS/Windows would need
separate implementations (`ps`/Activity Monitor APIs on macOS,
performance counters on Windows) - not built yet.

It polls `/api/monitor/snapshot` once a second and computes rates
(CPU%, KB/s) client-side from consecutive raw counter samples, so the
server itself stays stateless - no per-client polling state to manage.

## Alerts

A third tab, next to Live Monitor - the other half of the original vision
(the incident-management-style reference image): what Snort has actually
caught, not just whether it's running.

- Live feed of parsed alerts, newest first, color-coded by priority
- Rolling alerts-per-minute timeline (last 30 minutes)
- Top alert types and top source IPs

Parses Snort's `alert_fast` output - the format the setup wizard already
configures Snort to write. Same stateless-polling approach as Live
Monitor: re-reads and re-parses the log file on each 2-second poll rather
than tracking a byte offset server-side. Point it at wherever Snort is
actually logging to (defaults to `/var/log/snort/aegis-alert-fast.log`,
editable if you ran Snort with a different `-l`).

## Known gaps to pick up next

- **Baseline preprocessors verified against docs, not yet against a real
  Snort run.** `frag3`/`stream5` config is copied from Snort's official
  `README.frag3`/`README.stream5` examples, but hasn't been through an
  actual `snort -T` on a real box yet at time of writing - flag this if
  it turns out to need adjustment.
- **Service restart** is intentionally not automated (see the Apply step's
  note) - restarting a running IDS is not something to do silently.
- **Snort 3 support**: detected and flagged, not yet built. Would need a
  parallel `.lua`-syntax code path in `snortBridge.js`.
- **Live dashboard**: not built yet. Once a person completes this wizard,
  Snort is writing `alert_fast` lines - the next phase tails that file,
  parses it, and renders it in the dashboard layout from your reference
  image.
- **Manual-apply staging dirs** (`/tmp/aegis-apply-*`) are deliberately not
  cleaned up when `pkexec` is unavailable or cancelled, since the shown
  command still references them. They'll accumulate a little in `/tmp`
  over repeated cancelled attempts - harmless, but worth a cleanup pass
  eventually (e.g. sweep on app startup).

## Write permissions (resolved)

`/etc/snort/snort.conf` and `/etc/snort/rules/` are root-owned on a
standard install. Apply uses OS-native privilege escalation to request
authorization and perform the backup + write, without Aegis ever handling
your password directly:

- **Linux**: `pkexec` (PolicyKit graphical prompt)
- **macOS**: `osascript ... with administrator privileges` (native prompt)
- **Windows**: a UAC prompt via PowerShell's `Start-Process -Verb RunAs`

If none of these succeed (cancelled, no auth agent, etc.), Aegis falls
back to showing the exact command to run yourself - the same
backup-then-copy operation, staged and ready to paste.

**Tested so far: Linux only** (the `pkexec` and manual-fallback paths, on
Ubuntu 24.04). The macOS and Windows elevation code paths are written to
the correct native mechanism for each OS but have not been run on real
Windows/macOS machines yet - the GitHub Actions workflow below will at
least confirm they *build*, but actually exercising the elevation prompts
needs a real macOS/Windows tester.

## Building installers for all three platforms

You can't reliably produce a signed macOS `.dmg` from Linux - Apple
requires a real Mac for that - and cross-compiled Windows builds are
similarly unreliable. The right way to do this is to build on real
runners for each OS, which is exactly what
`.github/workflows/release.yml` does:

1. Push a version tag: `git tag v0.1.0 && git push origin v0.1.0`
2. GitHub Actions spins up Windows, macOS, and Linux runners, builds a
   native installer on each, and attaches all three to a GitHub Release
   automatically.
3. Anyone can then download the right installer for their OS from the
   Releases page - no build tools required on their end.

To build locally instead (only produces an installer for whatever OS
you're currently on):

```bash
npm run dist:linux   # AppImage + .deb
npm run dist:mac     # .dmg + .zip  (must run on an actual Mac)
npm run dist:win     # NSIS .exe   (best run on actual Windows)
```



