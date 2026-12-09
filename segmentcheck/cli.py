"""SegmentCheck — does the network segmentation hold from where you stand?

Name the zones that should be out of reach from this segment (OT, servers, management, PCI, backup, another
site...). SegmentCheck connects to a sample of their hosts on the ports that matter and records, per port, whether
it is open, answered with a reset (the path is open, only the host said no), silently dropped, or rejected by a
router. The result is the evidence a segmentation test needs: zone by zone, what passes and what does not, with
the source address it was tested from. Optional egress checks test outbound ports to a host you name."""
from __future__ import annotations

import asyncio
import errno
import ipaddress
import json
import random
import socket
import struct
from datetime import datetime, timezone

from . import __version__
from . import _core as core

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 88, 102, 111, 135, 139, 161, 389, 443, 445, 502, 623, 1433, 1521, 2049, 2404, 3306,
                 3389, 5432, 5900, 5985, 5986, 6379, 8080, 8443, 9200, 20000, 44818]
EGRESS_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 1194, 1723, 3389, 4444, 5900, 8080, 8443]
CRITICAL_PORTS = {102: "S7", 502: "Modbus", 2404: "IEC 104", 20000: "DNP3", 44818: "EtherNet/IP", 47808: "BACnet",
                  623: "IPMI", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 22: "SSH", 445: "SMB", 1433: "MSSQL", 5900: "VNC"}
UNREACH = {errno.EHOSTUNREACH, errno.ENETUNREACH, getattr(errno, "WSAEHOSTUNREACH", 10065), getattr(errno, "WSAENETUNREACH", 10051),
           errno.EACCES, errno.EPERM}


# --------------------------------------------------------------------------- zones

def parse_zone(tok: str) -> tuple[str, str]:
    name, sep, spec = tok.partition("=")
    return (name.strip(), spec.strip()) if sep else (tok.strip(), tok.strip())


def sample_hosts(spec: str, per24: int, full: bool, seed: int = 0) -> list[str]:
    """Hosts of a zone. Networks larger than a /24 are sampled per /24 (first, last and evenly spaced hosts plus one
    random) unless ``full``; single hosts, ranges and host names are used as they are."""
    if "/" not in spec:
        return [t.host for t in core.expand_token(spec)]
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError as e:
        raise core.TargetError("bad network %s" % spec) from e
    if full or net.num_addresses <= 256:
        if net.num_addresses > core.DEFAULT_MAX_HOSTS:
            raise core.TargetError("network too large for --full: " + spec)
        return [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    rnd = random.Random(seed or int(net.network_address))
    out = []
    subs = net.subnets(new_prefix=24) if net.version == 4 else net.subnets(new_prefix=120)
    for i, sub in enumerate(subs):
        if i >= 4096:
            break
        hosts = list(sub.hosts())
        if not hosts:
            continue
        n, want = len(hosts), min(max(per24, 1), len(hosts))
        fixed = want - 1 if want > 2 else want                   # one slot stays random when there are more than two
        pick = {round(k * (n - 1) / (fixed - 1)) for k in range(fixed)} if fixed > 1 else {0}
        while len(pick) < want:
            pick.add(rnd.randrange(n))
        out += [str(hosts[j]) for j in sorted(pick)]
    return out


def source_for(host: str) -> str:
    """The local address the OS would use towards ``host`` (no packet is sent)."""
    try:
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.connect((host, 9))
            return s.getsockname()[0]
    except OSError:
        return ""


# --------------------------------------------------------------------------- probes

async def tcp_state(host: str, port: int, timeout: float) -> str:
    try:
        _, w = await core.tcp_open(host, port, timeout)
    except ConnectionRefusedError:
        return "closed"
    except (asyncio.TimeoutError, TimeoutError):
        return "filtered"
    except OSError as e:
        return "rejected" if e.errno in UNREACH or getattr(e, "winerror", None) in (10065, 10051) else "filtered"
    await core.close(w)
    return "open"


DNS_Q = struct.pack(">HHHHHH", 0x5345, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x01\x00\x01"
NTP_Q = b"\x23" + b"\x00" * 47
UDP_PAYLOADS = {53: DNS_Q, 123: NTP_Q}


def udp_state(host: str, port: int, timeout: float) -> str:
    payload = UDP_PAYLOADS.get(port)
    if payload is None:
        return "untested"
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            s.send(payload)
            return "open" if s.recv(2048) else "filtered"
        except ConnectionRefusedError:
            return "closed"                                    # ICMP port unreachable: the path is open
        except (socket.timeout, TimeoutError):
            return "filtered"
        except OSError as e:
            return "rejected" if e.errno in UNREACH else "filtered"


# --------------------------------------------------------------------------- analysis

def parse_allow(items: list) -> dict:
    """['ot:443,8443', 'servers:*'] -> {'ot': {443, 8443}, 'servers': None (everything)}"""
    out = {}
    for it in items or []:
        zone, _, ports = it.partition(":")
        if not ports:
            raise core.TargetError("--allow needs ZONE:PORTS, got %s" % it)
        out[zone.strip()] = None if ports.strip() == "*" else set(core.parse_ports(ports))
    return out


def summarise(zone: str, spec: str, results: list, allow: dict) -> dict:
    """results: [(host, proto, port, state)] for one zone."""
    allowed = allow.get(zone, set())
    hosts = sorted({h for h, *_ in results}, key=ip_key)
    open_ = [(h, pr, p) for h, pr, p, st in results if st == "open"]
    closed = [(h, pr, p) for h, pr, p, st in results if st == "closed"]
    violations = [(h, pr, p) for h, pr, p in open_ if allowed is not None and p not in allowed]
    counts = {}
    for *_, st in results:
        counts[st] = counts.get(st, 0) + 1
    reach = sorted({h for h, *_ in open_ + closed}, key=ip_key)
    return {"zone": zone, "network": spec, "source": source_for(hosts[0]) if hosts else "", "hosts_tested": len(hosts),
            "probes": len(results), "hosts_reachable": len(reach), "open": ["%s:%s%s" % (h, p, "/udp" if pr == "udp" else "") for h, pr, p in open_],
            "violations": ["%s:%s%s" % (h, p, "/udp" if pr == "udp" else "") for h, pr, p in violations],
            "allowed": "all" if allowed is None else sorted(allowed), "states": counts, "reachable_hosts": reach,
            "closed_sample": ["%s:%s" % (h, p) for h, _, p in closed[:20]],
            "_violation_ports": sorted({p for _, _, p in violations})}


def ip_key(h: str):
    try:
        a = ipaddress.ip_address(h)
        return (a.version, int(a), "")
    except ValueError:
        return (9, 0, h)


def findings(rows: list, egress: dict | None) -> list[core.Finding]:
    out = []
    for r in rows:
        z, src = r["zone"], r["source"] or "this host"
        host = r["network"]
        if r["violations"]:
            crit = sorted({CRITICAL_PORTS[p] for p in r["_violation_ports"] if p in CRITICAL_PORTS})
            ics = any(p in (102, 502, 2404, 20000, 44818, 47808) for p in r["_violation_ports"])
            out.append(core.Finding(host, None, "segment-open-ports", "Zone '%s' reachable: %d open service(s) from %s" % (z, len(r["violations"]), src),
                                    "critical" if ics else "high",
                                    "From %s, %d of %d tested host(s) in '%s' (%s) answered, with open ports %s%s. Traffic that "
                                    "should stop at the zone boundary reaches services%s." % (
                                        src, r["hosts_reachable"], r["hosts_tested"], z, host, ", ".join(r["violations"][:25]),
                                        " ..." if len(r["violations"]) > 25 else "",
                                        " including " + ", ".join(crit) if crit else ""),
                                    {"zone": z, "network": host, "source": r["source"], "open": r["violations"], "states": r["states"]},
                                    "Enforce the zone boundary on the firewall / router ACL: deny by default from this segment, "
                                    "and allow only the documented flows (source, destination, port). Retest after the change."))
        elif r["hosts_reachable"]:
            out.append(core.Finding(host, None, "segment-path-open", "Zone '%s': packets pass, only the hosts refuse" % z, "medium",
                                    "From %s, %d host(s) in '%s' answered with TCP resets / ICMP port unreachable (e.g. %s): no "
                                    "open port was found on the tested set, but nothing between the segments drops the traffic. "
                                    "The next service that starts on those hosts is reachable." % (
                                        src, r["hosts_reachable"], z, ", ".join(r["closed_sample"][:5])),
                                    {"zone": z, "network": host, "source": r["source"], "states": r["states"],
                                     "reachable_hosts": r["reachable_hosts"][:50]},
                                    "Drop (not only reject at the host) traffic from this segment at the zone boundary."))
        elif r["probes"]:
            out.append(core.Finding(host, None, "segment-filtered", "Zone '%s' filtered from %s" % (z, src), "info",
                                    "%d probe(s) to %d host(s) in '%s' got no answer or were rejected by a router (%s). This is the "
                                    "expected result; keep it as evidence of the test." % (
                                        r["probes"], r["hosts_tested"], z, ", ".join("%s %d" % kv for kv in sorted(r["states"].items()))),
                                    {"zone": z, "network": host, "source": r["source"], "states": r["states"]}, ""))
    if egress and egress["open"]:
        web_only = all(p.split(":")[-1].split("/")[0] in ("80", "443") for p in egress["open"])
        out.append(core.Finding(egress["host"], None, "segment-egress", "Outbound connections allowed to %s on %d port(s)" % (egress["host"], len(egress["open"])),
                                "low" if web_only else "medium",
                                "From %s, TCP connections to %s succeeded on %s. %s" % (
                                    egress["source"] or "this host", egress["host"], ", ".join(p.split(":")[-1] for p in egress["open"]),
                                    "Only web ports: expected when a proxy is not enforced, but direct outbound web traffic bypasses "
                                    "the proxy's filtering." if web_only else
                                    "Direct outbound access on these ports lets malware reach its command server and data leave "
                                    "without passing a proxy."),
                                {"host": egress["host"], "source": egress["source"], "open": egress["open"], "states": egress["states"]},
                                "Allow outbound traffic only through the proxy / mail relay / DNS resolver; deny direct egress "
                                "from user and server segments."))
    return out


# --------------------------------------------------------------------------- run

async def probe_all(items, args) -> list:
    async def one(it):
        zone, host, proto, port = it
        st = await tcp_state(host, port, args.timeout) if proto == "tcp" else await asyncio.to_thread(udp_state, host, port, args.timeout)
        return zone, host, proto, port, st
    return await core.run_all(items, one, args.concurrency, args.rate, not args.quiet, "probes")


# -- listener: the far side of a two-sided test -----------------------------------------------------------------------

async def listen(args) -> int:
    """Accepts TCP connections on the given ports for --listen-time seconds and records which sources reached each port.
    Nothing is sent; each connection is closed right away."""
    ports = core.parse_ports(args.listen)
    seen: dict = {}
    servers, failed = [], []

    def handler_for(port):
        async def h(reader, writer):
            peer = writer.get_extra_info("peername") or ("?", 0)
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            e = seen.setdefault((port, peer[0]), {"count": 0, "first": now, "last": now})
            e["count"] += 1
            e["last"] = now
            writer.close()
        return h
    for port in ports:
        try:
            servers.append(await asyncio.start_server(handler_for(port), args.listen_address, port))
        except OSError as e:
            failed.append("%d (%s)" % (port, e.strerror or e))
    core.info("segmentcheck: listening on %d port(s) for %d s%s" % (len(servers), args.listen_time,
                                                                     "; could not bind " + ", ".join(failed) if failed else ""), args.quiet)
    try:
        await asyncio.sleep(args.listen_time)
    finally:
        for srv in servers:
            srv.close()
    report = core.Report("segmentcheck", __version__, targets=len(ports))
    report.results = [{"zone": "listener", "network": "%s:%d" % (args.listen_address, port), "source": src, "hosts_tested": 1,
                       "hosts_reachable": 1, "state_counts": "connections=%d" % e["count"],
                       "result": "reached from %s (%s .. %s)" % (src, e["first"], e["last"]), "port": port, "connections": e["count"],
                       "first": e["first"], "last": e["last"]}
                      for (port, src), e in sorted(seen.items(), key=lambda kv: (kv[0][0], ip_key(kv[0][1])))]
    report.results += [{"zone": "listener", "network": "%s:%d" % (args.listen_address, port), "source": "", "hosts_tested": 0,
                        "hosts_reachable": 0, "state_counts": "", "result": "no connection", "port": port}
                       for port in ports if not any(k[0] == port for k in seen) and str(port) not in " ".join(failed)]
    core.write_report(report, args, COLUMNS)
    return 0


# -- merge: one source x zone matrix from several runs -----------------------------------------------------------------

def merge_reports(docs: list) -> tuple[list, list]:
    rows, findings, keys = [], [], set()
    for d in docs:
        for r in d.get("results", []):
            if r.get("zone") == "listener":
                rows.append({"source": r.get("source", ""), "zone": "listener " + r.get("network", ""), "network": r.get("network", ""),
                             "result": r.get("result", ""), "open": []})
                continue
            rows.append({"source": r.get("source", ""), "zone": r.get("zone", ""), "network": r.get("network", ""),
                         "result": r.get("result", ""), "open": r.get("violations", [])})
        for f in d.get("findings", []):
            k = (f.get("check"), f.get("host"), f.get("title"))
            if k in keys:
                continue
            keys.add(k)
            findings.append(core.Finding(f.get("host", ""), f.get("port"), f.get("check", ""), f.get("title", ""), f.get("severity", "info"),
                                         f.get("detail", ""), f.get("evidence", {}) or {}, f.get("remediation", "")))
    rows.sort(key=lambda r: (r["source"], r["zone"]))
    return rows, findings


async def merge(args) -> int:
    docs = []
    for path in args.merge:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        if d.get("tool") not in (None, "segmentcheck"):
            raise core.TargetError("%s is not a segmentcheck report" % path)
        docs.append(d)
    report = core.Report("segmentcheck", __version__, targets=len(docs))
    report.results, report.findings = merge_reports(docs)
    sources = sorted({r["source"] for r in report.results if r["source"]})
    core.info("segmentcheck: merged %d run(s) from %d source(s)" % (len(docs), len(sources)), args.quiet)
    core.write_report(report, args, MERGE_COLUMNS)
    return 0


async def run(args) -> int:
    if args.merge:
        return await merge(args)
    if args.listen:
        return await listen(args)
    allow = parse_allow(args.allow)
    zones, items = [], []
    tcp_ports = core.parse_ports(args.ports) if args.ports else DEFAULT_PORTS
    udp_ports = [53, 123] if args.udp else []
    toks = list(args.targets)
    for f in args.input_list or []:
        toks += core.read_lines(f)
    for tok in toks:
        tok = tok.split("#", 1)[0].strip()
        if not tok:
            continue
        name, spec = parse_zone(tok)
        hosts = sample_hosts(spec, args.sample, args.full)
        zones.append((name, spec, hosts))
    for f in args.from_results or []:
        hosts = list(dict.fromkeys(t.host for t in core.targets_from_results(f)))
        zones.append(("from:%s" % f.replace("\\", "/").rsplit("/", 1)[-1], f, hosts))
    if not zones and not args.egress:
        raise core.TargetError("give at least one zone (NAME=CIDR or CIDR) or --egress HOST")
    nhosts = sum(len(h) for _, _, h in zones)
    if nhosts > args.max_hosts:
        raise core.TargetError("%d hosts exceed --max-hosts %d (use --sample, or raise the limit)" % (nhosts, args.max_hosts))
    for name, _, hosts in zones:
        for h in hosts:
            items += [(name, h, "tcp", p) for p in tcp_ports] + [(name, h, "udp", p) for p in udp_ports]
    egress = None
    if args.egress:
        eports = core.parse_ports(args.egress_ports) if args.egress_ports else EGRESS_PORTS
        items += [("__egress__", args.egress, "tcp", p) for p in eports]
    report = core.Report("segmentcheck", __version__, targets=nhosts + (1 if args.egress else 0))
    core.info("segmentcheck: %d zone(s), %d host(s), %d probe(s)" % (len(zones), nhosts, len(items)), args.quiet)
    res = [r for r in await probe_all(items, args) if r]
    rows = []
    for name, spec, _ in zones:
        rows.append(summarise(name, spec, [(h, pr, p, st) for z, h, pr, p, st in res if z == name], allow))
    if args.egress:
        er = [(h, pr, p, st) for z, h, pr, p, st in res if z == "__egress__"]
        states = {}
        for *_, st in er:
            states[st] = states.get(st, 0) + 1
        egress = {"host": args.egress, "source": source_for(args.egress) if not any(c.isalpha() for c in args.egress) else "",
                  "open": ["%s:%d" % (h, p) for h, _, p, st in er if st == "open"], "states": states}
        rows.append({"zone": "egress", "network": args.egress, "source": egress["source"], "hosts_tested": 1, "probes": len(er),
                     "hosts_reachable": 1 if egress["open"] or states.get("closed") else 0, "open": egress["open"],
                     "violations": egress["open"], "allowed": [], "states": states, "reachable_hosts": [], "closed_sample": [],
                     "_violation_ports": []})
    report.findings = findings([r for r in rows if r["zone"] != "egress"], egress)
    for r in rows:
        r.pop("_violation_ports", None)
        r["result"] = ("%d open: %s%s" % (len(r["violations"]), ", ".join(r["violations"][:6]), " ..." if len(r["violations"]) > 6 else "")
                       if r["violations"] else "reachable (resets only)" if r["hosts_reachable"] else "filtered")
        r["state_counts"] = " ".join("%s=%d" % kv for kv in sorted(r["states"].items()))
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


MERGE_COLUMNS = [("source", "FROM"), ("zone", "ZONE"), ("network", "NETWORK"), ("result", "RESULT")]
COLUMNS = [("zone", "ZONE"), ("network", "NETWORK"), ("source", "FROM"), ("hosts_tested", "HOSTS"), ("hosts_reachable", "REACHABLE"),
           ("state_counts", "PROBES"), ("result", "RESULT")]


def parser():
    p = core.base_parser("segmentcheck", "Test that the zones that should be out of reach from this segment really are: TCP "
                         "(and optionally UDP) probes to a sample of each zone's hosts on the ports that matter, open / reset / "
                         "dropped / router-rejected per port, and optional egress checks.", __version__,
                         epilog="examples:\n  segmentcheck ot=10.20.0.0/16 mgmt=10.99.0.0/24 pci=10.40.1.0/24\n"
                                "  segmentcheck servers=10.10.0.0/16 --allow servers:80,443 --sample 6 -o seg-office.json\n"
                                "  segmentcheck --egress egress-test.example.org --egress-ports 1-1024")
    p.set_defaults(concurrency=256, timeout=2.0, no_targets_ok=lambda a: bool(a.egress or a.listen or a.merge))
    g = p.add_argument_group("zones (positional TARGET = NAME=CIDR, a CIDR, a range or a host)")
    g.add_argument("-p", "--ports", help="TCP ports to test (default: %d segmentation-relevant ports)" % len(DEFAULT_PORTS))
    g.add_argument("--udp", action="store_true", help="also test UDP 53 (DNS query) and 123 (NTP request)")
    g.add_argument("--sample", type=int, default=4, metavar="N", help="hosts per /24 in networks larger than a /24 (default %(default)s)")
    g.add_argument("--full", action="store_true", help="test every host, no sampling")
    g.add_argument("--allow", action="append", metavar="ZONE:PORTS", help="ports that may be open in a zone ('*' = any); repeatable")
    e = p.add_argument_group("egress (opt-in; uses a host you name)")
    e.add_argument("--egress", metavar="HOST", help="test outbound TCP to this host (your own listener, or a public port tester)")
    e.add_argument("--egress-ports", help="ports for --egress (default %s)" % ",".join(map(str, EGRESS_PORTS)))
    m = p.add_argument_group("two-sided tests and several vantage points")
    m.add_argument("--listen", metavar="PORTS", help="listener mode: accept TCP on these ports and record which sources reach them "
                   "(run it in the target segment while segmentcheck runs from the other side)")
    m.add_argument("--listen-time", type=int, default=600, metavar="S", help="how long the listener runs (default %(default)s s)")
    m.add_argument("--listen-address", default="0.0.0.0", help="address the listener binds (default %(default)s)")
    m.add_argument("--merge", nargs="+", metavar="JSON", help="merge several segmentcheck -o JSON runs (from different segments, "
                   "and listener runs) into one source x zone matrix")
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
