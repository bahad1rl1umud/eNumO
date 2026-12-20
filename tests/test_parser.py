import os

from core.parser import parse_nmap_xml

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "sample_nmap.xml")


def test_only_open_ports_parsed():
    ports = parse_nmap_xml(FIX)
    assert [(p.port, p.protocol) for p in ports] == [(22, "tcp"), (80, "tcp"), (161, "udp")]


def test_service_and_version():
    ports = {p.port: p for p in parse_nmap_xml(FIX)}
    assert ports[22].service == "ssh"
    assert ports[22].service_version() == "OpenSSH 8.9p1"
    assert ports[80].product == "nginx"
    assert ports[161].service == "snmp"


def test_missing_file_returns_empty_list():
    assert parse_nmap_xml(os.path.join(os.path.dirname(FIX), "nope.xml")) == []


def test_broken_xml_returns_empty_list():
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        bad = os.path.join(d, "bad.nmap")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write("<nmaprun><host>")
        assert parse_nmap_xml(bad) == []
