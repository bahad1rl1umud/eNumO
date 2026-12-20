"""Regression tests for audit fixes (XML parsing, vhosts, SMB, LDAP, tools, CLI)."""
from __future__ import annotations

import contextlib
import io
import os
import tempfile

import main as enumr8_main
from core.dispatcher import ModuleContext
from core.html_report import build_html
from core.models import PortInfo, TargetFindings
from core.nmap import _discovered_ports, run_phase1
from core.runner import RunResult
from core.tools import CHECKED_TOOLS, check_tools, missing_tools
from modules.http_module import HttpModule
from modules.ldap_module import LdapModule
from modules.smb_module import SmbModule
from modules.snmp_module import SnmpModule


def _write(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _port_xml(port: int, service: str, product: str = "", version: str = "",
              proto: str = "tcp") -> str:
    return (
        f'<port protocol="{proto}" portid="{port}">'
        '<state state="open"/>'
        f'<service name="{service}" product="{product}" version="{version}"/>'
        "</port>"
    )


def _xml(ports_xml: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<nmaprun><host><ports>{ports_xml}</ports></host></nmaprun>"
    )


class ScriptedRunner:
    """Calls ``handler(module, args) -> (stdout, exit_code)``."""

    def __init__(self, handler):
        self.calls: list[tuple[str, list[str]]] = []
        self.handler = handler

    def run(self, module, args, timeout=None, stdin_data=None):
        self.calls.append((module, list(args)))
        out, code = self.handler(module, list(args))
        return RunResult(
            command=list(args), exit_code=code, stdout=out, stderr="",
            duration_s=0.0, timed_out=False,
        )


class RecordingRunner:
    """Returns canned stdout per module name and records every call."""

    def __init__(self, stdout_by_module: dict[str, str] | None = None,
                 exit_code: int = 0):
        self.calls: list[tuple[str, list[str]]] = []
        self.stdout_by_module = stdout_by_module or {}
        self.exit_code = exit_code

    def run(self, module, args, timeout=None, stdin_data=None):
        self.calls.append((module, list(args)))
        return RunResult(
            command=list(args), exit_code=self.exit_code,
            stdout=self.stdout_by_module.get(module, ""), stderr="",
            duration_s=0.0, timed_out=False,
        )


# -- core/nmap.py: -oA writes .xml, not .nmap -------------------------------

def test_discovered_ports_prefers_xml_over_nmap_text():
    with tempfile.TemporaryDirectory() as d:
        base = os.path.join(d, "tcp_all")
        _write(base + ".xml", _xml(_port_xml(22, "ssh", "OpenSSH", "8.9")))
        _write(base + ".nmap", "80/tcp open http\n")
        result = RunResult([], 0, "80/tcp open http\n", "", 0.0, False)
        assert _discovered_ports(base, result) == {22}


def test_run_phase1_reads_xml_and_merges_udp():
    with tempfile.TemporaryDirectory() as d:
        def handler(module, args):
            base = args[args.index("-oA") + 1]
            if module == "phase1-tcp-full":
                _write(base + ".xml",
                       _xml(_port_xml(22, "ssh", "OpenSSH", "8.9")))
            elif module == "phase1-service-scan":
                _write(base + ".xml",
                       _xml(_port_xml(22, "ssh", "OpenSSH", "8.9")))
                _write(base + ".nmap", "80/tcp open http\n")  # must be ignored
            elif module == "phase1-udp-top20":
                _write(base + ".xml",
                       _xml(_port_xml(161, "snmp", proto="udp")))
            return "", 0

        runner = ScriptedRunner(handler)
        ports = run_phase1("10.0.0.5", runner, d, 1000, "T3", 3)

    by_port = {(p.port, p.protocol): p for p in ports}
    assert set(by_port) == {(22, "tcp"), (161, "udp")}
    assert by_port[(22, "tcp")].service_version() == "OpenSSH 8.9"
    assert by_port[(161, "udp")].service == "snmp"
    svc_call = next(args for m, args in runner.calls
                    if m == "phase1-service-scan")
    assert svc_call[svc_call.index("-p") + 1] == "22"


def test_run_phase1_without_udp_skips_udp_scan():
    with tempfile.TemporaryDirectory() as d:
        def handler(module, args):
            base = args[args.index("-oA") + 1]
            if module in ("phase1-tcp-full", "phase1-service-scan"):
                _write(base + ".xml",
                       _xml(_port_xml(443, "https", "nginx", "1.24")))
            return "", 0

        runner = ScriptedRunner(handler)
        ports = run_phase1("10.0.0.5", runner, d, 1000, "T3", 2, udp=False)
        modules = [m for m, _ in runner.calls]

    assert "phase1-udp-top20" not in modules
    assert [(p.port, p.protocol, p.service_version()) for p in ports] == [
        (443, "tcp", "nginx 1.24")
    ]


def test_run_phase1_falls_back_to_stdout_when_service_xml_missing():
    with tempfile.TemporaryDirectory() as d:
        def handler(module, args):
            if module == "phase1-tcp-full":
                return "22/tcp open ssh\n", 0
            if module == "phase1-service-scan":
                return "22/tcp open ssh OpenSSH 8.9p1\n", 0
            return "", 0

        ports = run_phase1("10.0.0.5", ScriptedRunner(handler), d, 1000,
                           "T3", 2, udp=False)

    assert len(ports) == 1
    assert ports[0].port == 22 and ports[0].service == "ssh"


# -- modules/http_module.py: vhost fuzzing actually runs for hostnames ------

def test_http_vhost_fuzz_runs_only_with_hostname():
    with tempfile.TemporaryDirectory() as d:
        wl = os.path.join(d, "words.txt")
        _write(wl, "admin\n")
        port = PortInfo(80, "tcp", "open", "http")

        runner = RecordingRunner(
            stdout_by_module={"http-vhost-fuzz": "admin.example.test\n"}
        )
        ctx_host = ModuleContext(runner=runner, scans_dir=d, wordlist=wl,
                                 hostname="example.test")
        notes = HttpModule().run("127.0.0.1", port, ctx_host)

        vhost_calls = [args for m, args in runner.calls
                       if m == "http-vhost-fuzz"]
        assert len(vhost_calls) == 1
        args = vhost_calls[0]
        assert args[args.index("-u") + 1] == "http://127.0.0.1:80/"
        assert args[args.index("-H") + 1] == "Host: FUZZ.example.test"
        assert any(n.kind == "vhost" and "admin.example.test" in n.detail
                   for n in notes)

        runner_ip = RecordingRunner()
        ctx_ip = ModuleContext(runner=runner_ip, scans_dir=d, wordlist=wl,
                               hostname=None)
        HttpModule().run("127.0.0.1", port, ctx_ip)
        assert not [m for m, _ in runner_ip.calls if m == "http-vhost-fuzz"]


def test_http_whatweb_flags_capture_tech_fingerprint():
    with tempfile.TemporaryDirectory() as d:
        wl = os.path.join(d, "words.txt")
        _write(wl, "admin\n")
        runner = RecordingRunner(
            stdout_by_module={"http-whatweb": "http://127.0.0.1:80/ [200 OK] nginx\n"}
        )
        notes = HttpModule().run(
            "127.0.0.1", PortInfo(80, "tcp", "open", "http"),
            ModuleContext(runner=runner, scans_dir=d, wordlist=wl),
        )
    args = next(a for m, a in runner.calls if m == "http-whatweb")
    assert "-q" not in args and "--color=never" in args
    assert any(n.kind == "web-tech" and "nginx" in n.detail for n in notes)


# -- modules/smb_module.py --------------------------------------------------

def test_smb_uses_target_port_and_detects_unsigned_signing():
    with tempfile.TemporaryDirectory() as d:
        runner = RecordingRunner(stdout_by_module={
            "smb-nmap-scripts": (
                "| smb2-security-mode:\n"
                "|   3.1.1:\n"
                "|_    Message signing enabled but not required\n"
            ),
        })
        notes = SmbModule().run(
            "10.0.0.5", PortInfo(445, "tcp", "open", "microsoft-ds"),
            ModuleContext(runner=runner, scans_dir=d),
        )

    calls = dict(runner.calls)
    client = calls["smb-smbclient-list"]
    assert client[client.index("-p") + 1] == "445"
    assert client[client.index("-m") + 1] == "SMB2"
    assert any(n.kind == "smb-signing-not-required" for n in notes)


# -- modules/ldap_module.py: WinRM ports get an NSE script ------------------

def test_ldap_module_selects_nse_script_for_winrm_and_rdp():
    with tempfile.TemporaryDirectory() as d:
        ctx = ModuleContext(runner=RecordingRunner(), scans_dir=d)
        LdapModule().run("10.0.0.5", PortInfo(5985, "tcp", "open", "wsman"), ctx)
        winrm = dict(ctx.runner.calls)["ldap-nmap-scripts-5985"]
        assert winrm[winrm.index("--script") + 1] == "http-title"

        ctx2 = ModuleContext(runner=RecordingRunner(), scans_dir=d)
        LdapModule().run("10.0.0.5", PortInfo(3389, "tcp", "open", "unknown"),
                         ctx2)
        rdp = dict(ctx2.runner.calls)["ldap-nmap-scripts-3389"]
        assert rdp[rdp.index("--script") + 1] == (
            "rdp-enum-encryption,rdp-ntlm-info"
        )


# -- modules/mail_module.py: case-insensitive user-enum detection -----------

def test_mail_detects_valid_users_case_insensitively():
    import modules.mail_module as mail_mod

    original = mail_mod.banner_grab
    mail_mod.banner_grab = lambda *a, **k: "220 mail.example.test ESMTP"
    try:
        with tempfile.TemporaryDirectory() as d:
            runner = RecordingRunner(stdout_by_module={
                "mail-nmap-scripts-25": "|   Valid users: alice, bob\n",
            })
            notes = mail_mod.MailModule().run(
                "127.0.0.1", PortInfo(25, "tcp", "open", "smtp"),
                ModuleContext(runner=runner, scans_dir=d),
            )
    finally:
        mail_mod.banner_grab = original

    kinds = {n.kind for n in notes}
    assert "mail-banner" in kinds and "mail-user-enum" in kinds


# -- modules/snmp_module.py: all three communities are tried ----------------

def test_snmp_tries_all_communities_before_onesixtyone():
    with tempfile.TemporaryDirectory() as d:
        runner = RecordingRunner(exit_code=127)
        SnmpModule().run(
            "10.0.0.5", PortInfo(161, "udp", "open", "snmp"),
            ModuleContext(runner=runner, scans_dir=d),
        )
    assert [m for m, _ in runner.calls] == [
        "snmp-walk-public", "snmp-walk-private", "snmp-walk-community",
        "snmp-onesixtyone",
    ]


# -- core/tools.py: every invoked tool is in the check list -----------------

def test_tool_check_covers_every_module_tool():
    expected = {
        "nmap", "curl", "whatweb", "ffuf", "enum4linux-ng", "smbclient",
        "smbmap", "showmount", "rpcinfo", "dig", "snmpwalk", "onesixtyone",
        "ldapsearch", "redis-cli", "searchsploit",
    }
    assert expected <= set(CHECKED_TOOLS)
    assert len(CHECKED_TOOLS) == len(set(CHECKED_TOOLS))
    checked = check_tools()
    assert list(checked) == CHECKED_TOOLS
    assert set(missing_tools()) <= set(CHECKED_TOOLS)


# -- main.py: target helpers and friendly CLI errors ------------------------

def test_output_dir_helpers():
    assert enumr8_main._target_slug("10.10.10.1") == "10.10.10.1"
    assert enumr8_main._target_slug("10.0.0.0/24") == "10.0.0.0_24"
    assert "/" not in enumr8_main._target_slug("bad:name/with*chars?")
    assert enumr8_main._target_slug("con") == "_con"
    assert enumr8_main._output_dir_for("10.0.0.1", None, False) == os.path.join(
        "results", "10.0.0.1")
    assert enumr8_main._output_dir_for("10.0.0.1", "out", False) == "out"
    assert enumr8_main._output_dir_for("10.0.0.1", "out", True) == os.path.join(
        "out", "10.0.0.1")


def test_is_hostname_separates_ips_and_cidr():
    assert enumr8_main._is_hostname("example.com")
    assert not enumr8_main._is_hostname("10.0.0.1")
    assert not enumr8_main._is_hostname("10.0.0.0/24")
    assert not enumr8_main._is_hostname("::1")


def test_target_file_with_utf8_bom_is_parsed_cleanly():
    class Args:
        target = None

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "targets.txt")
        with open(path, "w", encoding="utf-8-sig") as fh:
            fh.write("# comment line\n10.0.0.1\n\n10.0.0.1\n10.0.0.2\n")
        args = Args()
        args.target_file = path
        assert enumr8_main.load_targets(args) == ["10.0.0.1", "10.0.0.2"]


def test_missing_target_file_exits_with_usage_error():
    missing = os.path.join(tempfile.gettempdir(),
                           "enumr8-targets-that-do-not-exist-12345.txt")
    err = io.StringIO()
    out = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
        try:
            enumr8_main.main(["-f", missing, "--yes"])
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError("expected SystemExit(2)")
    assert "cannot read target file" in err.getvalue()


# -- core/html_report.py: English document language -------------------------

def test_html_language_is_english():
    doc = build_html(TargetFindings("10.0.0.1", "2026-12-20T00:00:00+00:00"))
    assert '<html lang="en">' in doc
    assert 'lang="az"' not in doc
