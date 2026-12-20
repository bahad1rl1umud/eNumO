"""HTTP/HTTPS enumeration: whatweb, dir fuzzing, robots, headers, vhosts."""
from __future__ import annotations

import json
import os
import re

from core.models import Note, PortInfo
from modules.base import note, save_output

_TLS_PORTS = {443, 8443, 9443}
_TLS_SERVICES = {"https", "ssl/http", "http-ssl"}
_HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 9000}
_HTTP_SERVICES = {"http", "http-alt", "http-proxy"}

_BUILTIN_WORDS = """admin
login
api
uploads
backup
config
.env
.git/HEAD
robots.txt
index.html
dashboard
server-status
phpinfo.php""".split()

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class HttpModule:
    name = "http"

    def can_handle(self, port: PortInfo) -> bool:
        return (
            port.service in _TLS_SERVICES
            or port.service in _HTTP_SERVICES
            or port.port in _TLS_PORTS
            or port.port in _HTTP_PORTS
        )

    def run(self, target: str, port: PortInfo, ctx) -> list[Note]:
        runner = ctx.runner
        scheme = "https" if self._is_tls(port) else "http"
        base = f"{scheme}://{target}:{port.port}"
        out: list[Note] = []

        # -q silences all output in whatweb 0.6.x; --color=never keeps plain text
        r = runner.run("http-whatweb",
                       ["whatweb", "--no-errors", "--color=never", base],
                       timeout=120)
        save_output(ctx.scans_dir, f"whatweb_{port.port}.txt", r.output)
        if r.stdout.strip():
            first = next((l for l in r.stdout.splitlines() if l.strip()), "")
            if first:
                out.append(note(self.name, port, "web-tech", first[:300]))

        out.extend(self._dir_fuzz(runner, port, ctx, base))

        for path in ("robots.txt", "sitemap.xml"):
            r = runner.run(f"http-fetch-{path}",
                           ["curl", "-sS", "-m", "15", f"{base}/{path}"], timeout=30)
            save_output(ctx.scans_dir, f"{path}_{port.port}.txt", r.stdout)
            if r.ok and r.stdout.strip():
                out.append(note(self.name, port, f"fetch-{path}",
                                f"{len(r.stdout)} bytes"))

        r = runner.run("http-headers",
                       ["curl", "-sS", "-i", "-m", "15", base], timeout=30)
        save_output(ctx.scans_dir, f"headers_{port.port}.txt", r.stdout)
        if r.stdout.strip():
            status = next((l.strip() for l in r.stdout.splitlines()
                           if l.startswith("HTTP/")), "")
            title = self._title(r.stdout)
            out.append(note(self.name, port, "headers",
                            " | ".join(x for x in (status, f"title: {title}" if title else "") if x)))

        if ctx.hostname:
            out.extend(self._vhost_fuzz(runner, port, ctx, base))
        return out

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _is_tls(port: PortInfo) -> bool:
        return port.service in _TLS_SERVICES or port.port in _TLS_PORTS

    @staticmethod
    def _title(body: str) -> str:
        m = _TITLE_RE.search(body)
        return " ".join(m.group(1).split())[:120] if m else ""

    def _wordlist(self, ctx) -> str:
        if ctx.wordlist and os.path.exists(ctx.wordlist):
            return ctx.wordlist
        path = os.path.join(ctx.scans_dir, "wordlist.txt")
        if not os.path.exists(path):
            save_output(ctx.scans_dir, "wordlist.txt", "\n".join(_BUILTIN_WORDS) + "\n")
        return path

    def _dir_fuzz(self, runner, port: PortInfo, ctx, base: str) -> list[Note]:
        wl = self._wordlist(ctx)
        json_out = os.path.join(ctx.scans_dir, f"ffuf_{port.port}.json")
        r = runner.run(
            "http-ffuf",
            ["ffuf", "-u", f"{base}/FUZZ", "-w", wl,
             "-mc", "200,201,204,301,302,307,401,403,500",
             "-t", "40", "-timeout", "10", "-s", "-of", "json", "-o", json_out],
            timeout=600,
        )
        save_output(ctx.scans_dir, f"ffuf_{port.port}.txt", r.output)
        out: list[Note] = []
        for item in self._read_ffuf_json(json_out):
            out.append(note(self.name, port, "found-dir", item, "notable"))
        if not out:
            # -s + -of json keeps stdout quiet, so fall back to plain stdout hits
            for line in r.stdout.splitlines():
                if line.strip().startswith(("http://", "https://")):
                    out.append(note(self.name, port, "found-dir",
                                    line.strip(), "notable"))
        return out

    @staticmethod
    def _read_ffuf_json(path: str) -> list[str]:
        if not os.path.exists(path):
            return []
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return []
        results = []
        for item in data.get("results", []):
            url = item.get("url", "")
            if url:
                results.append(f"{url} [{item.get('status')}] len={item.get('length')}")
        return results

    def _vhost_fuzz(self, runner, port: PortInfo, ctx, base: str) -> list[Note]:
        wl = self._wordlist(ctx)
        r = runner.run(
            "http-vhost-fuzz",
            ["ffuf", "-u", f"{base}/", "-w", wl,
             "-H", f"Host: FUZZ.{ctx.hostname}",
             "-mc", "200,301,302,401,403", "-t", "40", "-timeout", "10", "-s"],
            timeout=600,
        )
        save_output(ctx.scans_dir, f"vhosts_{port.port}.txt", r.output)
        out: list[Note] = []
        for line in r.stdout.splitlines():
            if line.strip():
                out.append(note(self.name, port, "vhost", line.strip(), "notable"))
        return out


MODULE = HttpModule()
