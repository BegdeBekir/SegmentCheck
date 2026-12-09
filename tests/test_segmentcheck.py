import asyncio
import json
import socket
import threading

import pytest

from segmentcheck import _core as core
from segmentcheck import cli


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return s, s.getsockname()[1]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_parse_zone():
    assert cli.parse_zone("ot=10.20.0.0/16") == ("ot", "10.20.0.0/16")
    assert cli.parse_zone("10.1.1.0/24") == ("10.1.1.0/24", "10.1.1.0/24")


def test_sample_small_network_is_complete():
    assert len(cli.sample_hosts("10.0.0.0/24", 4, False)) == 254
    assert cli.sample_hosts("10.0.0.5", 4, False) == ["10.0.0.5"]
    assert cli.sample_hosts("10.0.0.1-3", 4, False) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_sample_large_network():
    hosts = cli.sample_hosts("10.20.0.0/22", 4, False)
    assert len(hosts) == 16
    assert "10.20.0.1" in hosts and "10.20.0.254" in hosts and "10.20.3.1" in hosts and "10.20.3.254" in hosts
    assert hosts == cli.sample_hosts("10.20.0.0/22", 4, False)                     # deterministic
    assert len(cli.sample_hosts("10.20.0.0/22", 2, False)) == 8
    assert len(cli.sample_hosts("10.20.0.0/22", 4, True)) == 1022


def test_tcp_states():
    srv, port = listener()
    assert asyncio.run(cli.tcp_state("127.0.0.1", port, 2)) == "open"
    assert asyncio.run(cli.tcp_state("127.0.0.1", free_port(), 2)) in ("closed", "filtered")   # Windows may time out on RST
    srv.close()


def test_tcp_state_errors(monkeypatch):
    async def refused(*a, **k):
        raise ConnectionRefusedError()

    async def timeout(*a, **k):
        raise asyncio.TimeoutError()

    async def unreach(*a, **k):
        raise OSError(cli.errno.EHOSTUNREACH, "No route to host")
    for fn, want in ((refused, "closed"), (timeout, "filtered"), (unreach, "rejected")):
        monkeypatch.setattr(cli.core, "tcp_open", fn)
        assert asyncio.run(cli.tcp_state("10.0.0.1", 80, 1)) == want


def test_udp_dns_open_and_silent(monkeypatch):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    seen = []

    def h():
        d, a = u.recvfrom(512)
        seen.append(d)
        u.sendto(d[:2] + b"\x81\x80" + d[4:], a)
    threading.Thread(target=h, daemon=True).start()
    port = u.getsockname()[1]
    monkeypatch.setitem(cli.UDP_PAYLOADS, port, cli.DNS_Q)          # the payload is chosen by port
    assert cli.udp_state("127.0.0.1", port, 2) == "open"
    assert seen[0][12:] == b"\x07example\x03com\x00\x00\x01\x00\x01"
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    monkeypatch.setitem(cli.UDP_PAYLOADS, silent.getsockname()[1], cli.NTP_Q)
    assert cli.udp_state("127.0.0.1", silent.getsockname()[1], 0.5) == "filtered"
    assert cli.udp_state("127.0.0.1", 9, 1) == "untested"


def test_parse_allow():
    assert cli.parse_allow(["ot:443,8443", "srv:*"]) == {"ot": {443, 8443}, "srv": None}
    with pytest.raises(core.TargetError):
        cli.parse_allow(["ot"])


def res(*rows):
    return list(rows)


def test_summary_and_findings():
    r = cli.summarise("ot", "10.20.0.0/24", res(("10.20.0.5", "tcp", 502, "open"), ("10.20.0.5", "tcp", 443, "open"),
                                                 ("10.20.0.6", "tcp", 22, "closed"), ("10.20.0.7", "tcp", 22, "filtered")),
                      {"ot": {443}})
    assert r["violations"] == ["10.20.0.5:502"] and r["hosts_reachable"] == 2 and r["hosts_tested"] == 3
    f = cli.findings([r], None)
    assert f[0].check == "segment-open-ports" and f[0].severity == "critical" and "Modbus" in f[0].detail

    r = cli.summarise("srv", "10.10.0.0/24", res(("10.10.0.5", "tcp", 3389, "open")), {})
    assert cli.findings([r], None)[0].severity == "high"
    r = cli.summarise("srv", "10.10.0.0/24", res(("10.10.0.5", "tcp", 3389, "open")), {"srv": None})
    assert r["violations"] == [] and cli.findings([r], None)[0].check == "segment-path-open"

    r = cli.summarise("mgmt", "10.99.0.0/24", res(("10.99.0.1", "tcp", 22, "closed")), {})
    f = cli.findings([r], None)
    assert f[0].check == "segment-path-open" and f[0].severity == "medium"

    r = cli.summarise("pci", "10.40.0.0/24", res(("10.40.0.1", "tcp", 22, "filtered"), ("10.40.0.1", "tcp", 80, "rejected")), {})
    f = cli.findings([r], None)
    assert f[0].check == "segment-filtered" and f[0].severity == "info" and "filtered 1" in f[0].detail


def test_egress_findings():
    e = {"host": "egress.example", "source": "10.0.0.9", "open": ["egress.example:443"], "states": {"open": 1, "filtered": 3}}
    assert cli.findings([], e)[0].severity == "low"
    e["open"].append("egress.example:4444")
    assert cli.findings([], e)[0].severity == "medium"


def test_end_to_end(tmp_path):
    srv, port = listener()
    out = tmp_path / "seg.json"
    rc = cli.main(["local=127.0.0.1", "-p", str(port), "--allow", "x:1", "-q", "-o", str(out), "--timeout", "1"])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["results"][0]["zone"] == "local" and data["results"][0]["violations"] == ["127.0.0.1:%d" % port]
    assert data["findings"][0]["check"] == "segment-open-ports"
    srv.close()


def test_needs_a_zone():
    with pytest.raises(SystemExit):
        cli.main([])


# --- final pass: listener mode and merge ---------------------------------------------------------------------------------
import json as _json
import socket as _socket
import threading as _threading
import time as _time


def _free_port():
    s = _socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_listener_records_sources(tmp_path):
    port = _free_port()
    out = tmp_path / "listen.json"

    def knock():
        for _ in range(50):
            try:
                _socket.create_connection(("127.0.0.1", port), timeout=1).close()
                _socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return
            except OSError:
                _time.sleep(0.1)
    _threading.Thread(target=knock, daemon=True).start()
    assert cli.main(["--listen", str(port), "--listen-time", "2", "--listen-address", "127.0.0.1", "-q", "-o", str(out)]) == 0
    rows = _json.loads(out.read_text())["results"]
    assert rows[0]["source"] == "127.0.0.1" and rows[0]["port"] == port and rows[0]["connections"] == 2


def test_merge_matrix(tmp_path):
    a = {"tool": "segmentcheck", "results": [{"zone": "ot", "network": "10.20.0.0/16", "source": "10.1.0.5", "result": "filtered",
                                               "violations": []}],
         "findings": [{"host": "10.20.0.1", "port": 502, "check": "segment-open", "title": "OT reachable", "severity": "high"}]}
    b = {"tool": "segmentcheck", "results": [{"zone": "ot", "network": "10.20.0.0/16", "source": "10.3.0.9", "result": "1 open: 10.20.0.1:502",
                                               "violations": ["10.20.0.1:502"]}],
         "findings": [{"host": "10.20.0.1", "port": 502, "check": "segment-open", "title": "OT reachable", "severity": "high"}]}
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(_json.dumps(a))
    pb.write_text(_json.dumps(b))
    out = tmp_path / "m.json"
    assert cli.main(["--merge", str(pa), str(pb), "-q", "-o", str(out)]) == 0
    d = _json.loads(out.read_text())
    assert [(r["source"], r["result"]) for r in d["results"]] == [("10.1.0.5", "filtered"), ("10.3.0.9", "1 open: 10.20.0.1:502")]
    assert len(d["findings"]) == 1
