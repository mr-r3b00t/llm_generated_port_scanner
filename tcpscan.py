#!/usr/bin/env python3
"""
tcpscan.py — TCP connect scanner (standard library only, no privileges).

State logic (per port):
    connect succeeds (errno 0)          -> open
    connection refused (ECONNREFUSED)   -> closed
    timeout / unreachable / reset-late  -> filtered

OPERATIONAL CAVEATS (read these):
  * This is a CONNECT scan, not a SYN scan. It completes the full TCP
    handshake, so every open port lands in the target's application and
    firewall logs as a genuine inbound connection. It is not stealthy.
  * "filtered" is deliberately ambiguous: a silently-dropped SYN and a
    host that is merely slow look identical from the client side. Do not
    over-trust it — treat it as "no clean answer", not "definitely a firewall".
  * Banner grabbing (--banners) sends/receives a small amount of data on
    open ports. That is extra noise and extra log entries. Off by default.

AUTHORIZED TESTING ONLY. You are responsible for having permission to scan
the target.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import errno
import ipaddress
import json
import random
import socket
import sys
import time
from dataclasses import dataclass, asdict
from typing import Iterable, Optional

# ---------------------------------------------------------------------------
# Named port sets — convenience only, edit to taste.
# ---------------------------------------------------------------------------
PORT_SETS = {
    # Small, fast, high-signal default.
    "common": [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587,
        993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986,
        6379, 8000, 8080, 8443, 9200, 27017,
        # offensive-tooling / C2 defaults worth flagging on an estate:
        50050,   # Cobalt Strike team server default
        1080,    # SOCKS
        4444,    # Metasploit default
    ],
    # nmap-ish top ~100 TCP, trimmed.
    "top100": [
        7, 20, 21, 22, 23, 25, 26, 53, 79, 80, 81, 88, 106, 110, 111,
        113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445,
        465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990,
        993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723,
        1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389,
        3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
        5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080,
        8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154,
        49155, 49156, 49157,
    ],
}

OPEN, CLOSED, FILTERED = "open", "closed", "filtered"


@dataclass
class Result:
    port: int
    state: str
    rtt_ms: Optional[float] = None      # round-trip to connect, open ports only
    banner: Optional[str] = None        # first bytes off the socket, if grabbed


# ---------------------------------------------------------------------------
# Target resolution
# ---------------------------------------------------------------------------
def resolve(target: str, want: str = "auto") -> tuple[int, str]:
    """
    Resolve target to (address_family, address_string).

    want: "4" force IPv4, "6" force IPv6, "auto" take whatever resolves first.
    Raises SystemExit with a clean message on failure.
    """
    family = {"4": socket.AF_INET, "6": socket.AF_INET6, "auto": 0}[want]
    try:
        infos = socket.getaddrinfo(target, None, family, socket.SOCK_STREAM)
    except socket.gaierror as e:
        sys.exit(f"[!] cannot resolve {target!r}: {e}")
    if not infos:
        sys.exit(f"[!] no addresses for {target!r}")
    af, _, _, _, sockaddr = infos[0]
    return af, sockaddr[0]


# ---------------------------------------------------------------------------
# Port-spec parsing:  "22,80,443"  "1-1024"  "80,443,8000-8100"  "common"
# ---------------------------------------------------------------------------
def parse_ports(spec: str) -> list[int]:
    if spec in PORT_SETS:
        return list(PORT_SETS[spec])
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not (0 < p < 65536)]
    if bad:
        sys.exit(f"[!] port(s) out of range 1-65535: {sorted(bad)}")
    return sorted(ports)


# ---------------------------------------------------------------------------
# Single-port scan
# ---------------------------------------------------------------------------
def scan_port(af: int, ip: str, port: int, timeout: float,
              grab: bool, banner_bytes: int) -> Result:
    s = socket.socket(af, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.monotonic()
    try:
        rc = s.connect_ex((ip, port))
    except (socket.timeout, OSError):
        s.close()
        return Result(port, FILTERED)
    rtt = (time.monotonic() - t0) * 1000.0

    if rc == 0:
        banner = None
        if grab:
            banner = _grab_banner(s, timeout, banner_bytes)
        s.close()
        return Result(port, OPEN, round(rtt, 1), banner)

    s.close()
    if rc == errno.ECONNREFUSED:
        return Result(port, CLOSED)
    # ETIMEDOUT, EHOSTUNREACH, ENETUNREACH, late RST, etc.
    return Result(port, FILTERED)


def _grab_banner(s: socket.socket, timeout: float, nbytes: int) -> Optional[str]:
    """
    Best-effort, passive-ish banner read. Many services (SSH, SMTP, FTP)
    speak first. For those that don't, we nudge with a bare CRLF — harmless
    for HTTP-ish services, ignored by most others. Failures are swallowed.
    """
    try:
        s.settimeout(min(timeout, 2.0))
        try:
            data = s.recv(nbytes)
        except (socket.timeout, OSError):
            data = b""
        if not data:
            try:
                s.sendall(b"\r\n")
                data = s.recv(nbytes)
            except (socket.timeout, OSError):
                data = b""
        if not data:
            return None
        text = data.decode("latin-1", "replace").strip()
        # collapse to a single readable line
        return " ".join(text.split())[:200] or None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def scan(af: int, ip: str, ports: list[int], *, timeout: float, workers: int,
         grab: bool, banner_bytes: int, shuffle: bool) -> list[Result]:
    order = list(ports)
    if shuffle:
        random.shuffle(order)
    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(scan_port, af, ip, p, timeout, grab, banner_bytes): p
            for p in order
        }
        results = [f.result() for f in cf.as_completed(futs)]
    results.sort(key=lambda r: r.port)
    return results


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def print_human(target: str, ip: str, results: list[Result],
                elapsed: float, show_all: bool) -> None:
    fam = "IPv6" if ":" in ip else "IPv4"
    header = f"TCP connect scan of {target} ({ip}, {fam})"
    print(header)
    print("-" * len(header))
    shown = 0
    for r in results:
        if r.state == CLOSED and not show_all:
            continue
        shown += 1
        line = f"{r.port:>6}/tcp  {r.state:<9}"
        if r.rtt_ms is not None:
            line += f" {r.rtt_ms:>6.1f}ms"
        if r.banner:
            line += f"  {r.banner}"
        print(line)

    counts = {OPEN: 0, CLOSED: 0, FILTERED: 0}
    for r in results:
        counts[r.state] += 1
    if shown == 0:
        print("(no open/filtered ports)")
    print("-" * len(header))
    print(f"{len(results)} ports scanned in {elapsed:.2f}s  |  "
          f"open {counts[OPEN]}  closed {counts[CLOSED]}  "
          f"filtered {counts[FILTERED]}")


def print_json(target: str, ip: str, results: list[Result],
               elapsed: float) -> None:
    out = {
        "target": target,
        "address": ip,
        "elapsed_s": round(elapsed, 3),
        "results": [asdict(r) for r in results],
    }
    print(json.dumps(out, indent=2))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tcpscan.py",
        description="Stdlib-only threaded TCP connect scanner. "
                    "Authorized testing only.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", help="hostname or IP (IPv4/IPv6)")
    p.add_argument("-p", "--ports", default="common",
                   help="ports: '22,80,443', '1-1024', '80,8000-8100', "
                        "or a named set (common, top100). default: common")
    p.add_argument("-t", "--timeout", type=float, default=1.0,
                   help="per-connection timeout in seconds (default 1.0)")
    p.add_argument("-w", "--workers", type=int, default=100,
                   help="concurrent connections (default 100)")
    p.add_argument("--banners", action="store_true",
                   help="grab a short banner from open ports (noisier)")
    p.add_argument("--banner-bytes", type=int, default=256,
                   help="max bytes to read for a banner (default 256)")
    p.add_argument("-4", dest="family", action="store_const", const="4",
                   help="force IPv4")
    p.add_argument("-6", dest="family", action="store_const", const="6",
                   help="force IPv6")
    p.add_argument("--shuffle", action="store_true",
                   help="randomize port order")
    p.add_argument("--all", action="store_true",
                   help="show closed ports too (default hides them)")
    p.add_argument("--json", action="store_true",
                   help="emit JSON instead of the human table")
    p.set_defaults(family="auto")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.workers < 1:
        sys.exit("[!] --workers must be >= 1")
    if args.timeout <= 0:
        sys.exit("[!] --timeout must be > 0")

    ports = parse_ports(args.ports)
    if not ports:
        sys.exit("[!] no ports to scan")

    af, ip = resolve(args.target, args.family)

    t0 = time.monotonic()
    results = scan(
        af, ip, ports,
        timeout=args.timeout, workers=min(args.workers, len(ports)),
        grab=args.banners, banner_bytes=args.banner_bytes,
        shuffle=args.shuffle,
    )
    elapsed = time.monotonic() - t0

    if args.json:
        print_json(args.target, ip, results, elapsed)
    else:
        print_human(args.target, ip, results, elapsed, args.all)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        raise SystemExit(130)
