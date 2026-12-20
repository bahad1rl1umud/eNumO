# enumr8

[![CI](https://github.com/bahad1rl1umud/enumr8/actions/workflows/ci.yml/badge.svg)](https://github.com/bahad1rl1umud/enumr8/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Yalnız **enumerasiya** edən CLI aləti (authorized pentest üçün): nmap,
whatweb/ffuf, enum4linux-ng, smbmap, searchsploit və s. üçün wrapper.
Exploit yoxdur — yalnız kəşf, raw çıxış və hesabat.

## Quraşdırma

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# Kali / Debian:
sudo apt install nmap whatweb nikto ffuf gobuster enum4linux smbmap \
     smbclient exploitdb dnsutils snmp onesixtyone nfs-common rpcbind ldap-utils curl
```

Windows-da əsas alətlər (nmap, curl, dig) PATH-də olmalıdır; `enum4linux-ng`,
`searchsploit`, `onesixtyone` adətən yoxdur — tool check bunu xəbərdarlıq kimi
göstərir və davam edir.

## İstifadə

```bash
python main.py -t 10.10.10.1 --yes -v
python main.py -f targets.txt --threads 5 --wordlist /path/words.txt --only http smb
python main.py -t 10.10.10.1 --skip http dns --timing T4 --min-rate 3000
python main.py -t 10.10.10.1 --yes --no-udp          # UDP top-20 skanını keç
python main.py -t 10.10.10.1 --yes --no-progress     # canlı panel olmadan
```

`Ctrl+C` zamanı toplanmış nəticələr `results/<target>/` altında saxlanılır
(`findings.json` + `summary.md` + `report.html`), yarımçıq modul nəticələri itmir.

## Progress UI (`rich`)

`rich` quraşdırılıbsa və stdout terminaldırsa, skan zamanı canlı panel göstərilir:

- fırlanan spinner + cari əmr (`phase1-tcp-full: nmap -p- -T3 …`, `http-ffuf: ffuf …`)
  — hər xarici tool `CommandRunner` hook-u vasitəsilə statusa çıxır;
- Phase 2 üçün irəliləyiş barı (`Modul/port (N)`, `M/N`);
- keçən vaxt (`TimeElapsedColumn`).

Şərtlər: `rich` paketi (`pip install -r requirements.txt`) + terminal. `rich`
yoxdursa, `--no-progress` verilərsə və ya çıxış pipe/redirect olunarsa, avtomatik
sadə mətn rejiminə keçir (panel heç bir halda skanı pozmur).

## Nəticə strukturu

```
results/<target>/
├── report.html         # tək fayllı vizual hesabat (inline CSS, dark mode, print)
├── summary.md          # oxunaqlı hesabat + növbəti manual addımlar
├── findings.json       # maşın-oxunaqlı: portlar, notlar, searchsploit, əmrlər
├── commands.log        # hər xarici əmr: timestamp, exit code, duration
└── scans/              # hər tool-un xam çıxışı (fayl başına bir əmr)
```

## HTML hesabat (`report.html`)

`core/html_report.py` tərəfindən hər hədəf üçün avtomatik yazılır:

- **statistika kartları** (açıq portlar, interesting notlar, searchsploit, əmrlər);
- **open ports** cədvəli (port, protokol, state, servis, versiya);
- **findings by service** — servis üzrə qruplaşdırılmış notlar, severity badge-ləri ilə;
- **interesting items**, **searchsploit matches** (`<details>` bloklarında),
  **suggested next steps**, **commands executed** (exit code / müddət / əmr);
- tamamilə **self-contained**: xarici CSS/JS/şəkil yoxdur, `file://` ilə açılır;
- bütün dinamik mətn (banner, title, tool çıxışı, əmr sətri) `html.escape` ilə
  qaçırılır — uzaq servisdən gələn `<script>` və s. hesabatda işləmir;
- `prefers-color-scheme: dark` dəstəyi və print stilləri var.

`summary.md`-nin sonunda `report.html`-ə işarə var; hər ikisi `findings.json` və
`commands.log` ilə eyni qovluqda yaranır.

## Yeni modul əlavə etmək

`modules/<x>_module.py` yaradın, `can_handle(port)` və `run(target, port, ctx)`
implementasiya edin, faylın sonuna `MODULE = <X>Module()` əlavə edin.
`*_module.py` faylları avtomatik discover olunur — registrasiya lazım deyil.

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

`ctx.runner.run(...)` heç vaxt exception atmır: `RunResult` qaytarır
(`exit_code`, `stdout`, `stderr`, `timed_out`). Tool yoxdursa `exit_code == 127`.

## Testlər

```bash
pytest tests/              # pytest varsa (requirements.txt-dən quraşdırılır)
python tests/run_tests.py  # stdlib-only runner (pytest lazım deyil)
```

CI (`.github/workflows/ci.yml`) hər push və PR-da Ubuntu + Windows üzərində
Python 3.12 və 3.13 ilə `pytest` işlədir.

## Dizayn qərarları

- **Runner** — bütün xarici çağırışlar `subprocess.run(list)`, `shell=True` yoxdur;
  target/banner mətnindən shell injection mümkün deyil. Hər çağırış loglanır.
- **Parser** — nmap XML-i `PortInfo`-ya çevirir; fayl yoxdursa/pozuqdursa boş
  siyahı qaytarır, run-u dayandırmır.
- **Dispatcher** — hər port üçün `can_handle()` uyğun gələn modullar seçilir;
  bir modulun xətası digərlərini dayandırmır.
- **Reporter** — `report.html` + `summary.md` + `findings.json` hər halda (Ctrl+C
  daxil) `finally`-də yazılır; HTML-də bütün dinamik mətn escape olunur.

## Limitasiyalar

- Tool check yalnız `shutil.which` ilə — versiya yoxlanmır.
- `nikto`, `gobuster`, `feroxbuster` hazırda modulda istifadə olunmur (yalnız
  check siyahısındadır); `--only` ilə aktivləşdirmək üçün modul yazılmalıdır.
- CIDR/hostname birbaşa nmap-a ötürülür, tool-level split yoxdur; hər hədəf
  üçün ayrı `results/` qovluğu yaranır.
- DNS AXFR yalnız `-t` hostname olduqda cəhd edilir (IP ilə zone adı bilinmir).
- `searchsploit` nəticələri mətn kimi saxlanılır, JSON parse edilmir.
- UDP yalnız `--top-ports 20`; tam UDP skanı yoxdur.
- HTML hesabat tək hədəf üçündür; bir neçə hədəf `-f` ilə verildikdə hər biri
  öz `results/<target>/report.html`-inə yazılır (birləşmiş indeks yoxdur).

## Gələcək ideyalar

Çox-hədəfli indeks səhifəsi, `--resume` (kəsilmiş scan-ı davam etdirmə),
CIDR split, TLS/ModSecurity yoxlamaları, nmap NSE template-ləri.

## Lisenziya

MIT — ətraflı: [LICENSE](LICENSE).

## Hüquqi xəbərdarlıq

Bu alət yalnız **icazə verilmiş** sistemlərdə və ya öz laboratoriyanda istifadə
üçün nəzərdə tutulub. İcazəsiz skan və ya enumerasiya bir çox yurisdiksiyada
qanunsuzdur. Alətdən istifadəyə görə bütün məsuliyyət istifadəçinin üzərindədir;
müəllif heç bir məsuliyyət daşımır.
