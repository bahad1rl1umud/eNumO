from core.dispatcher import discover_modules, select_modules
from core.models import PortInfo
from modules.http_module import HttpModule
from modules.smb_module import SmbModule

PORTS = [
    PortInfo(22, "tcp", "open", "ssh"),
    PortInfo(80, "tcp", "open", "http"),
    PortInfo(445, "tcp", "open", "microsoft-ds"),
    PortInfo(443, "tcp", "open", "http"),
]


def test_select_pairs_matching_modules():
    pairs = select_modules([HttpModule(), SmbModule()], PORTS)
    handled = {(m.name, p.port) for m, p in pairs}
    assert ("http", 80) in handled
    assert ("http", 443) in handled
    assert ("smb", 445) in handled
    assert ("http", 22) not in handled
    assert ("smb", 80) not in handled


def test_every_module_is_discovered_and_has_api():
    modules = discover_modules()
    names = {m.name for m in modules}
    assert {"http", "smb", "ftp", "ssh", "dns", "snmp", "rpc", "mail", "db", "ldap"} <= names
    for m in modules:
        assert isinstance(m.name, str) and m.name
        assert callable(m.can_handle) and callable(m.run)


def test_no_module_raises_on_can_handle():
    for m in discover_modules():
        for port in PORTS:
            m.can_handle(port)
