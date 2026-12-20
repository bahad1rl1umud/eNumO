# enumr8

[![CI](https://github.com/bahad1rl1umud/enumr8/actions/workflows/ci.yml/badge.svg)](https://github.com/bahad1rl1umud/enumr8/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An enumeration-only CLI tool (for authorized pentesting) that wraps nmap,
whatweb/ffuf, enum4linux-ng, smbmap, searchsploit and friends. No exploitation —
discovery, raw output capture and reporting only.

## How a scan runs

1. **Phase 1 — discovery (nmap):** full TCP port scan (`-p-`), then
   `-sC -sV` service/version detection on the discovered ports, then an
   optional UDP `--top-ports 20` scan (`--no-udp` to skip). Results are parsed
   from nmap's XML output (`-oA`).
2. **Phase 2 — modules:** every open port is paired with the service modules
   whose `can_handle()` matches, and the pairs run in a thread pool (`--threads`).
3. **Phase 3 — `searchsploit`:** unique `product version` strings are looked
   up in the local Exploit-DB mirror. Matches are recorded, never executed.
4. **Reports:** `findings.json`, `summary.md` and `report.html` are written for
   every target, including partial results on `Ctrl+C`.

## Requirements

- **Python 3.10+** (CI tests Python 3.12 and 3.13 on Linux and Windows).
- **External enumeration tools** on `PATH` (only the ones a used module needs):
  `nmap`, `curl`, `whatweb`, `ffuf`, `enum4linux-ng`, `smbclient`, `smbmap`,
  `showmount`, `rpcinfo`, `dig`, `snmpwalk`, `onesixtyone`, `ldapsearch`,
  `redis-cli`, `searchsploit`.
  The tool check at startup only warns about missing tools and continues.
- **Python packages** (`requirements.txt`): `rich` for the optional live
  progress panel, `pytest` for running the test suite. Without `rich` the CLI
  falls back to plain text.

## Installation

```bash
git clone https://github.com/bahad1rl1umud/enumr8.git
cd enumr8

python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# External tools on Kali Linux:
sudo apt install nmap whatweb nikto ffuf gobuster enum4linux-ng smbmap \
     smbclient exploitdb dnsutils snmp onesixtyone nfs-common rpcbind \
     ldap-utils curl
```

On Windows, put the tools you need (`nmap`, `curl`, `dig`, ...) on `PATH`;
`enum4linux-ng`, `searchsploit`, `onesixtyone`, `showmount` and `rpcinfo` are
usually not available there, and the tool check reports them as a warning.

## Usage

```bash
python main.py -t 10.10.10.1 --yes -v
python main.py -f targets.txt --threads 5 --wordlist /path/words.txt --only http smb
python main.py -t 10.10.10.1 --skip http dns --timing T4 --min-rate 3000
python main.py -t 10.10.10.1 --yes --no-udp          # skip the UDP top-20 scan
python main.py -t 10.10.10.1 --yes --no-progress     # no live panel
```

Without `--yes`, enumr8 asks for confirmation that you are authorized to test
the target before running anything.

### CLI options

| Option | Default | Description |
|---|---|---|
| `-t, --target` | — | Target IP, hostname or CIDR |
| `-f, --target-file` | — | File with targets, one per line (`#` comments allowed) |
| `-o, --output-dir` | `results/<target>` | Output directory (with `-f`, each target gets `<output-dir>/<target>/`) |
| `--threads` | `3` | Worker threads for Phase 2 (and nmap parallelism hint) |
| `--wordlist` | built-in list | Wordlist for the HTTP directory/vhost fuzzing |
| `--only` | all modules | Run only the listed modules (e.g. `--only http smb`) |
| `--skip` | none | Skip the listed modules (e.g. `--skip dns`) |
| `--min-rate` | `1000` | Passed to the full TCP nmap scan |
| `--timing` | `T3` | nmap timing template (`T0`–`T5`, `-T4` and `4` also accepted) |
| `--no-udp` | off | Skip the UDP `--top-ports 20` scan |
| `--no-progress` | off | Disable the live progress panel (plain text output) |
| `--yes` | off | Skip the scope confirmation prompt |
| `-v, --verbose` | off | Debug logging |

On `Ctrl+C` the results collected so far are saved under `results/<target>/`
(`findings.json` + `summary.md` + `report.html`); partial module results are not
lost.

## Modules

Modules are auto-discovered from `modules/*_module.py`; each one is triggered
by matching service names and/or port numbers.

| Module | Handles (service names / ports) | Tools | What it checks |
|---|---|---|---|
| `http` | `http`, `http-alt`, `http-proxy`, `https`, `ssl/http`, `http-ssl`; 80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443 | whatweb, ffuf, curl | Tech fingerprint, directory/file fuzzing (ffuf JSON), `robots.txt` / `sitemap.xml`, response headers + page title, vhost fuzzing on hostname targets |
| `smb` | `netbios-ssn`, `microsoft-ds`, `smb`, `smbdirect`; 139, 445 | enum4linux-ng, smbclient, smbmap, nmap NSE | Full enum, share listing, guest/null session access, SMB signing not required |
| `ftp` | `ftp`, `ftp-data`, `ftps`; 21 | curl, nmap NSE | Anonymous login and root listing, `ftp-anon` / `ftp-bounce` scripts |
| `ssh` | `ssh`; 22 | socket banner grab, nmap NSE | Banner/version, host keys, offered auth methods |
| `dns` | `domain`, `dns`; 53 | dig | `version.bind` disclosure, open-recursion hint, AXFR attempt on hostname targets |
| `snmp` | `snmp`, `snmptrap`, `snmp-trap`; 161 | snmpwalk, onesixtyone | Communities `public`, `private`, `community`; community probe |
| `rpc` | `rpcbind`, `mountd`, `nfs`, `portmap`, `nfs_acl`, `nlockmgr`; 111, 2049 | showmount, rpcinfo | NFS exports (`showmount -e`), registered RPC services |
| `mail` | `smtp`, `submission`, `pop3`, `imap`; 25, 110, 143, 465, 587, 993, 995 | socket banner grab, nmap NSE | Server banner, SMTP/POP3/IMAP enumeration scripts |
| `db` | `mysql`, `postgresql`, `redis`, `mongodb`, `ms-sql-*`, `couchdb`; 1433, 3306, 5432, 6379, 27017 | socket banner grab, redis-cli, nmap NSE | Version banner, unauthenticated Redis `PING`, DB info NSE scripts |
| `ldap` | `ldap`, `ldapssl`, `kerberos-sec`, `winrm`, `ms-wbt-server`; 88, 389, 636, 3389, 5985, 5986 | ldapsearch, nmap NSE | Anonymous bind (rootDSE), Kerberos/RDP/WinRM NSE information scripts |

## Progress UI (`rich`)

If `rich` is installed and stdout is a terminal, a live panel is shown while
scanning:

- spinning spinner + current command (`phase1-tcp-full: nmap -p- -T3 …`,
  `http-ffuf: ffuf …`) — every external tool reaches the status line through
  `CommandRunner` hooks;
- Phase 2 progress bar (`Phase 2 module/port (N)`, `M/N`);
- elapsed time (`TimeElapsedColumn`).

Requirements: the `rich` package (installed by `pip install -r requirements.txt`)
and a terminal. If `rich` is missing, `--no-progress` is given, or output is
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

With `-f targets.txt`, each target gets its own `results/<target>/` folder.
With `-f` **and** `-o out/`, each target gets `out/<target>/`.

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
`ctx` is a `ModuleContext` with `runner`, `scans_dir`, `wordlist`, `timing`,
`hostname` (set only for single-hostname targets) and `verbose`.

## Tests

```bash
pytest tests/              # if pytest is installed (from requirements.txt)
python tests/run_tests.py  # stdlib-only runner (no pytest needed)
```

The suite covers nmap XML parsing, the module dispatcher, smoke tests of every
module with all tools missing, summary/JSON reports, HTML report escaping and
structure, the `rich` progress UI and the runner hooks.

CI (`.github/workflows/ci.yml`) runs `pytest` on Ubuntu + Windows with
Python 3.12 and 3.13 on every push and pull request.

## Design decisions

- **Runner** — every external call goes through `subprocess.run(list)`, no
  `shell=True`; shell injection from target/banner text is not possible. Every
  call is logged.
- **Parser** — converts nmap XML (`-oA` → `.xml`) into `PortInfo` objects;
  returns an empty list for missing/corrupt files instead of aborting the run.
  If the service-scan XML is missing, Phase 1 falls back to the bare open-port
  list and scrapes service names from stdout.
- **Dispatcher** — pairs each port with the modules whose `can_handle()` matches;
  one failing module does not stop the others.
- **Reporter** — `report.html` + `summary.md` + `findings.json` are always
  written in `finally` (including Ctrl+C); all dynamic text is escaped in HTML.

## Limitations

- Tool check uses `shutil.which` only — versions are not verified.
- `nikto`, `gobuster`, `feroxbuster` are not used by any module yet (only in the
  check list); a module must be written to enable them.
- CIDR ranges are passed to nmap as-is. Ports and module results from all hosts
  in a CIDR are aggregated under the single target string (no per-host split);
  for module scans prefer one host per `-t`/`-f` entry. Hostname-only checks
  (vhost fuzzing, DNS AXFR) are skipped for IP and CIDR targets.
- DNS AXFR is attempted only when `-t` is a single hostname (the zone name is
  unknown for a bare IP). The recursion check is a hint: a resolver may answer
  from cache.
- `searchsploit` results are stored as text, not parsed as JSON.
- UDP is limited to `--top-ports 20`; there is no full UDP scan.
- Module findings are enumeration heuristics (e.g. "redis accepts PING without
  auth", "anonymous FTP listing returned bytes") and should be verified manually.
- The HTML report is per-target; with multiple targets via `-f` each gets its
  own `report.html` (no combined index page).

## Future ideas

Multi-target index page, `--resume` (continue an interrupted scan), per-host
results for CIDR targets, TLS/ModSecurity checks, nmap NSE templates.

## License

MIT — see [LICENSE](LICENSE).

## Legal disclaimer

This tool is intended for use only on **authorized** systems or your own lab.
Unauthorized scanning or enumeration is illegal in many jurisdictions. You are
solely responsible for how you use this tool; the author accepts no liability.
