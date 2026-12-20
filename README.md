# enumr8

[![CI](https://github.com/bahad1rl1umud/enumr8/actions/workflows/ci.yml/badge.svg)](https://github.com/bahad1rl1umud/enumr8/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An enumeration-only CLI tool (for authorized pentesting) that wraps nmap,
whatweb/ffuf, enum4linux-ng, smbmap, searchsploit and friends. No exploitation —
discovery, raw output capture and reporting only.

## Installation

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# Kali / Debian:
sudo apt install nmap whatweb nikto ffuf gobuster enum4linux smbmap \
     smbclient exploitdb dnsutils snmp onesixtyone nfs-common rpcbind ldap-utils curl
```

On Windows the core tools (`nmap`, `curl`, `dig`) must be on `PATH`;
`enum4linux-ng`, `searchsploit` and `onesixtyone` are usually missing — the
tool check reports them as a warning and continues.

## Usage

```bash
python main.py -t 10.10.10.1 --yes -v
python main.py -f targets.txt --threads 5 --wordlist /path/words.txt --only http smb
python main.py -t 10.10.10.1 --skip http dns --timing T4 --min-rate 3000
python main.py -t 10.10.10.1 --yes --no-udp          # skip the UDP top-20 scan
python main.py -t 10.10.10.1 --yes --no-progress     # no live panel
```

On `Ctrl+C` the results collected so far are saved under `results/<target>/`
(`findings.json` + `summary.md` + `report.html`); partial module results are not
lost.

## Progress UI (`rich`)

If `rich` is installed and stdout is a terminal, a live panel is shown while
scanning:

- spinning spinner + current command (`phase1-tcp-full: nmap -p- -T3 …`,
  `http-ffuf: ffuf …`) — every external tool reaches the status line through
  `CommandRunner` hooks;
- Phase 2 progress bar (`module/port (N)`, `M/N`);
- elapsed time (`TimeElapsedColumn`).

Requirements: the `rich` package (`pip install -r requirements.txt`) and a
terminal. If `rich` is missing, `--no-progress` is given, or output is
piped/redirected, it falls back to plain text automatically (the panel never
breaks a scan).

## Output layout

```
results/<target>/
├── report.html         # single-file visual report (inline CSS, dark mode, print)
├── summary.md          # readable report + suggested manual next steps
├── findings.json       # machine-readable: ports, notes, searchsploit, commands
├── commands.log        # every external command: timestamp, exit code, duration
└── scans/              # raw output of every tool (one file per command)
```

## HTML report (`report.html`)

Written automatically per target by `core/html_report.py`:

- **stat cards** (open ports, interesting notes, searchsploit matches, commands);
- **open ports** table (port, protocol, state, service, version);
- **findings by service** — notes grouped by service with severity badges;
- **interesting items**, **searchsploit matches** (in `<details>` blocks),
  **suggested next steps**, **commands executed** (exit code / duration / command);
- fully **self-contained**: no external CSS/JS/images, opens via `file://`;
- all dynamic text (banners, titles, tool output, command lines) is escaped
  with `html.escape` — `<script>` and friends coming from remote services do
  not execute in the report;
- `prefers-color-scheme: dark` support and print styles.

`summary.md` ends with a pointer to `report.html`; both are written to the same
folder as `findings.json` and `commands.log`.

## Adding a new module

Create `modules/<x>_module.py`, implement `can_handle(port)` and
`run(target, port, ctx)`, and append `MODULE = <X>Module()` at the end of the
file. `*_module.py` files are discovered automatically — no registration needed.

```python
from core.models import Note, PortInfo
from modules.base import note, save_output

class XModule:
    name = "x"
    def can_handle(self, port: PortInfo) -> bool:
        return port.port == 1234
    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        r = ctx.runner.run("x-probe", ["some-tool", target])
        save_output(ctx.scans_dir, "x_probe.txt", r.output)
        return [note(self.name, port, "x-found", r.stdout[:80], "notable")]

MODULE = XModule()
```

`ctx.runner.run(...)` never raises: it returns a `RunResult` (`exit_code`,
`stdout`, `stderr`, `timed_out`). Missing tool → `exit_code == 127`.

## Tests

```bash
pytest tests/              # if pytest is installed (from requirements.txt)
python tests/run_tests.py  # stdlib-only runner (no pytest needed)
```

CI (`.github/workflows/ci.yml`) runs `pytest` on Ubuntu + Windows with
Python 3.12 and 3.13 on every push and pull request.

## Design decisions

- **Runner** — every external call goes through `subprocess.run(list)`, no
  `shell=True`; shell injection from target/banner text is not possible. Every
  call is logged.
- **Parser** — converts nmap XML into `PortInfo` objects; returns an empty list
  for missing/corrupt files instead of aborting the run.
- **Dispatcher** — pairs each port with the modules whose `can_handle()` matches;
  one failing module does not stop the others.
- **Reporter** — `report.html` + `summary.md` + `findings.json` are always
  written in `finally` (including Ctrl+C); all dynamic text is escaped in HTML.

## Limitations

- Tool check uses `shutil.which` only — versions are not verified.
- `nikto`, `gobuster`, `feroxbuster` are not used by any module yet (only in the
  check list); a module must be written to enable them.
- CIDR/hostname is passed to nmap as-is, no tool-level splitting; each target
  gets its own `results/` folder.
- DNS AXFR is attempted only when `-t` is a hostname (the zone name is unknown
  for a bare IP).
- `searchsploit` results are stored as text, not parsed as JSON.
- UDP is limited to `--top-ports 20`; there is no full UDP scan.
- The HTML report is per-target; with multiple targets via `-f` each gets its
  own `results/<target>/report.html` (no combined index page).

## Future ideas

Multi-target index page, `--resume` (continue an interrupted scan), CIDR
split, TLS/ModSecurity checks, nmap NSE templates.

## License

MIT — see [LICENSE](LICENSE).

## Legal disclaimer

This tool is intended for use only on **authorized** systems or your own lab.
Unauthorized scanning or enumeration is illegal in many jurisdictions. You are
solely responsible for how you use this tool; the author accepts no liability.
