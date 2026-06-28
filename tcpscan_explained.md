# `tcpscan.py` — line-by-line explanation

A walkthrough of every line of executable code in the scanner. Comments and
docstrings are skipped (they explain themselves); line numbers refer to the
source as written.

---

## Shebang & imports

```python
#!/usr/bin/env python3
```
**Line 1.** The shebang. On Unix, if the file is marked executable (`chmod +x`),
the OS runs it with whatever `python3` is first on `PATH`. Using `/usr/bin/env`
rather than a hard-coded `/usr/bin/python3` makes it portable across systems
where Python lives elsewhere (e.g. a virtualenv or Homebrew).

```python
from __future__ import annotations
```
**Line 23.** Turns all type annotations into strings that are never evaluated at
runtime (PEP 563 behaviour). Two practical effects: annotations like
`tuple[int, str]` and `list[int]` work on older Python (3.7–3.9) without
importing from `typing`, and there's no runtime cost or import-order problem
from the hints. It must be the first statement after the docstring.

```python
import argparse
import concurrent.futures as cf
import errno
import ipaddress
import json
import random
import socket
import sys
import time
```
**Lines 25–33.** Standard-library imports — no third-party dependencies, which
was a design goal.
- `argparse` — builds the command-line interface.
- `concurrent.futures as cf` — the thread pool for concurrent connections; aliased to `cf` to keep call sites short.
- `errno` — symbolic names for OS error numbers (`ECONNREFUSED`, etc.) so the code reads meaningfully instead of comparing against magic integers.
- `ipaddress` — **currently unused.** Left over from earlier CIDR plans; harmless but you could delete it. Flagging it honestly.
- `json` — serialises the `--json` output.
- `random` — backs `--shuffle` (randomised port order).
- `socket` — the core networking primitive; everything actually happens here.
- `sys` — `sys.exit()` for clean error exits and `sys.stderr` for the interrupt message.
- `time` — `time.monotonic()` for RTT timing and total elapsed.

```python
from dataclasses import dataclass, asdict
```
**Line 34.** `dataclass` is the decorator that auto-generates `__init__`/`__repr__`
for the `Result` record. `asdict` converts a `Result` instance into a plain
`dict` for JSON output.

```python
from typing import Iterable, Optional
```
**Line 35.** `Optional[X]` is shorthand for "`X` or `None`", used on fields that
may be absent (`rtt_ms`, `banner`). `Iterable` is **currently unused** — another
safe-to-delete leftover.

---

## Port sets & state constants

```python
PORT_SETS = {
    "common": [ 21, 22, 23, ... 4444 ],
    "top100": [ 7, 20, 21, ... 49157 ],
}
```
**Lines 40–63.** A module-level dictionary mapping a name to a list of ports, so
the user can type `-p common` instead of a long numeric string. `common` is the
small, high-signal default (services you actually expect on an estate, plus a
few offensive-tooling defaults like 50050/4444/1080 worth flagging). `top100` is
a trimmed nmap-style wide sweep. These are plain data — edit freely.

```python
OPEN, CLOSED, FILTERED = "open", "closed", "filtered"
```
**Line 65.** Tuple-unpacking assignment that defines three string constants in
one line. Using named constants instead of bare `"open"` literals scattered
around means a typo becomes a `NameError` (caught immediately) rather than a
silent logic bug, and the three canonical states are defined in exactly one place.

---

## The `Result` record

```python
@dataclass
class Result:
    port: int
    state: str
    rtt_ms: Optional[float] = None
    banner: Optional[str] = None
```
**Lines 68–73.**
- `@dataclass` auto-writes the constructor and repr from the field declarations below it.
- `port: int` and `state: str` — required fields, no default, so they must be passed positionally.
- `rtt_ms: Optional[float] = None` — optional; defaults to `None` for closed/filtered ports where round-trip time is meaningless.
- `banner: Optional[str] = None` — optional; only populated when `--banners` is on and data came back.

This gives every scan result a single, typed, self-describing shape that flows
cleanly into both the human table and the JSON serialiser.

---

## `resolve()` — turning a target into an address

```python
def resolve(target: str, want: str = "auto") -> tuple[int, str]:
```
**Line 79.** Signature: takes the user's `target` (hostname or IP) and a family
preference; returns a 2-tuple of `(address_family, address_string)`.

```python
    family = {"4": socket.AF_INET, "6": socket.AF_INET6, "auto": 0}[want]
```
**Line 86.** A dict-as-switch: maps the `want` string to a socket family
constant. `AF_INET` = IPv4, `AF_INET6` = IPv6, and `0` means "any family" to
`getaddrinfo`. The trailing `[want]` immediately indexes the dict, so an invalid
value would raise `KeyError` (it can't, because the CLI constrains it).

```python
    try:
        infos = socket.getaddrinfo(target, None, family, socket.SOCK_STREAM)
    except socket.gaierror as e:
        sys.exit(f"[!] cannot resolve {target!r}: {e}")
```
**Lines 87–90.** `getaddrinfo` is the resolution workhorse: it handles hostnames
*and* literal IPs, IPv4 *and* IPv6, in one call. `None` for the port (we don't
need it resolved here), `SOCK_STREAM` restricts results to TCP. If DNS fails it
raises `gaierror`, which we catch and convert into a clean one-line exit via
`sys.exit()` — `{target!r}` uses `repr()` so the bad name is shown quoted.
Resolving once, up front, means a typo fails fast instead of producing one ugly
error per port.

```python
    if not infos:
        sys.exit(f"[!] no addresses for {target!r}")
```
**Lines 91–92.** Defensive guard: `getaddrinfo` normally raises on failure, but
if it ever returns an empty list we exit cleanly rather than crashing on the next
line's index.

```python
    af, _, _, _, sockaddr = infos[0]
    return af, sockaddr[0]
```
**Lines 93–94.** Each `getaddrinfo` entry is a 5-tuple
`(family, type, proto, canonname, sockaddr)`. We unpack the first result, keeping
the family (`af`) and discarding the middle three with throwaway `_` names.
`sockaddr` is itself a tuple whose first element is the address string (works for
both IPv4 `(ip, port)` and IPv6 `(ip, port, flow, scope)`), so `sockaddr[0]` is
the resolved IP. We return the family alongside it because the socket later must
be created with the *same* family.

---

## `parse_ports()` — interpreting the `-p` argument

```python
def parse_ports(spec: str) -> list[int]:
```
**Line 100.** Takes the raw `-p` string, returns a sorted list of integer ports.

```python
    if spec in PORT_SETS:
        return list(PORT_SETS[spec])
```
**Lines 101–102.** Fast path: if the spec is a named set (`common`/`top100`),
return a *copy* of it. `list(...)` copies so a caller can't mutate the module
constant by accident.

```python
    ports: set[int] = set()
```
**Line 103.** Accumulate into a `set` so duplicates (e.g. `80,80`) collapse
automatically and overlapping ranges don't double-count.

```python
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
```
**Lines 104–107.** Split the spec on commas and process each chunk. `.strip()`
tolerates whitespace like `"80, 443"`; the empty-check skips junk such as a
trailing comma (`"80,"`) without erroring.

```python
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
```
**Lines 108–113.** Range handling. `split("-", 1)` splits on the first hyphen
only. Convert both ends to `int`. If the user wrote it backwards (`443-80`) we
swap so the range is valid. `range(lo, hi + 1)` is inclusive of `hi` (Python
ranges are half-open, hence the `+1`), and `.update()` adds every port in the
range to the set.

```python
        else:
            ports.add(int(part))
```
**Lines 114–115.** Single-port case: convert and add.

```python
    bad = [p for p in ports if not (0 < p < 65536)]
    if bad:
        sys.exit(f"[!] port(s) out of range 1-65535: {sorted(bad)}")
```
**Lines 116–118.** Validation. A list comprehension collects any port outside
`1–65535` (the chained comparison `0 < p < 65536` reads like maths and is a
single expression). If anything's invalid, exit with the offending ports listed
and sorted.

```python
    return sorted(ports)
```
**Line 119.** Convert the set back to a deterministically ordered list so output
is predictable.

---

## `scan_port()` — the actual probe

```python
def scan_port(af: int, ip: str, port: int, timeout: float,
              grab: bool, banner_bytes: int) -> Result:
```
**Lines 125–126.** One port, one call, one `Result` back. Takes the address
family (so it can build the right socket), target IP, port, timeout, whether to
grab a banner, and the banner read size.

```python
    s = socket.socket(af, socket.SOCK_STREAM)
    s.settimeout(timeout)
```
**Lines 127–128.** Create a TCP socket (`SOCK_STREAM`) in the resolved family.
`settimeout` makes the upcoming connect *blocking with a deadline* — without it,
a filtered port could hang for the OS default (often ~2 minutes).

```python
    t0 = time.monotonic()
```
**Line 129.** Timestamp before connecting, for RTT. `monotonic()` (not
`time.time()`) is used because it never goes backwards if the system clock is
adjusted mid-scan — correct choice for measuring durations.

```python
    try:
        rc = s.connect_ex((ip, port))
    except (socket.timeout, OSError):
        s.close()
        return Result(port, FILTERED)
```
**Lines 130–134.** The core. `connect_ex` is the non-raising sibling of
`connect`: on most outcomes it *returns* an errno integer (`0` on success)
instead of throwing. **But** when a `settimeout` deadline is hit, it still
*raises* `socket.timeout` — so this `except` is load-bearing, not decorative. We
also catch the broader `OSError` for cases like an unreachable network surfacing
as an exception. On either, close the socket and report `filtered`. (Note: since
Python 3.10 `socket.timeout` is an alias of `OSError`, so naming both is
redundant but harmless and self-documenting.)

```python
    rtt = (time.monotonic() - t0) * 1000.0
```
**Line 135.** Reached only if connect *returned* rather than raised. Elapsed
seconds × 1000 → milliseconds.

```python
    if rc == 0:
        banner = None
        if grab:
            banner = _grab_banner(s, timeout, banner_bytes)
        s.close()
        return Result(port, OPEN, round(rtt, 1), banner)
```
**Lines 137–142.** Return code `0` means the handshake completed → **open**.
Optionally grab a banner *before* closing (the socket is still connected at this
point). Close, then return a fully-populated `Result` with RTT rounded to one
decimal.

```python
    s.close()
    if rc == errno.ECONNREFUSED:
        return Result(port, CLOSED)
    return Result(port, FILTERED)
```
**Lines 144–148.** Not open. Close first. A return code of `ECONNREFUSED` means
the host actively sent a RST — the port is reachable but nothing's listening →
**closed**. Anything else (`ETIMEDOUT`, `EHOSTUNREACH`, `ENETUNREACH`, a late
reset, etc.) is the ambiguous bucket → **filtered**.

---

## `_grab_banner()` — best-effort service fingerprint

```python
def _grab_banner(s: socket.socket, timeout: float, nbytes: int) -> Optional[str]:
```
**Line 151.** Leading underscore signals "internal helper". Takes the
*already-connected* socket, a timeout, and a max byte count; returns a cleaned
banner string or `None`.

```python
    try:
        s.settimeout(min(timeout, 2.0))
```
**Lines 157–158.** Wrap everything so a banner failure can never break the scan.
Cap the banner read at 2 s even if the scan timeout is larger, so a chatty-but-slow
service doesn't stall the worker.

```python
        try:
            data = s.recv(nbytes)
        except (socket.timeout, OSError):
            data = b""
```
**Lines 159–162.** First attempt: just listen. Many protocols (SSH, SMTP, FTP)
send a greeting the instant you connect, so we read up to `nbytes`. If nothing
arrives in time, fall back to empty bytes rather than erroring.

```python
        if not data:
            try:
                s.sendall(b"\r\n")
                data = s.recv(nbytes)
            except (socket.timeout, OSError):
                data = b""
```
**Lines 163–168.** If the service stayed silent, send a bare `CRLF` to nudge it.
This is enough to make many HTTP-ish servers respond with headers, and is
ignored harmlessly by most others. Read again; on failure, empty bytes.

```python
        if not data:
            return None
```
**Lines 169–170.** Still nothing → no banner.

```python
        text = data.decode("latin-1", "replace").strip()
```
**Line 171.** Decode raw bytes to text. `latin-1` never throws on arbitrary
bytes (every byte 0–255 maps to a character), and `"replace"` is a belt-and-braces
fallback. `.strip()` trims surrounding whitespace/newlines.

```python
        return " ".join(text.split())[:200] or None
```
**Line 173.** `text.split()` then `" ".join(...)` collapses all runs of
whitespace (including embedded newlines) into single spaces, giving one tidy
line. Truncate to 200 chars. The trailing `or None` converts an empty string
into `None` so callers get a consistent "no banner" sentinel.

```python
    except Exception:
        return None
```
**Lines 174–175.** Final safety net: any unexpected error in banner-grabbing
yields `None` instead of propagating. A fingerprint is a nice-to-have; it must
never sink the result.

---

## `scan()` — orchestration / concurrency

```python
def scan(af: int, ip: str, ports: list[int], *, timeout: float, workers: int,
         grab: bool, banner_bytes: int, shuffle: bool) -> list[Result]:
```
**Lines 181–182.** Drives the whole scan. The `*` makes every argument after it
**keyword-only**, so call sites must write `timeout=...`, `workers=...` etc. —
self-documenting and immune to positional-argument mistakes.

```python
    order = list(ports)
    if shuffle:
        random.shuffle(order)
```
**Lines 183–185.** Copy the port list (so we never mutate the caller's), then
optionally randomise it in place. Shuffling makes the probe sequence less
predictable.

```python
    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
```
**Line 186.** Create a thread pool sized to `workers`. The `with` block
guarantees the pool is shut down (and all threads joined) on exit. Threads are
the right model here because port scanning is **I/O-bound** — workers spend
their time blocked on the network, not fighting over the CPU, so the GIL is a
non-issue.

```python
        futs = {
            pool.submit(scan_port, af, ip, p, timeout, grab, banner_bytes): p
            for p in order
        }
```
**Lines 187–190.** A dict comprehension that submits one `scan_port` task per
port and maps each returned `Future` → its port number. `pool.submit` schedules
the call and returns immediately; the work runs on pool threads.

```python
        results = [f.result() for f in cf.as_completed(futs)]
```
**Line 191.** `as_completed` yields futures **in finish order**, not submit
order, so fast ports come back first and we never block on a slow one while
others are done. `f.result()` retrieves each `Result` (re-raising any exception
from the worker, though `scan_port` is written not to leak one).

```python
    results.sort(key=lambda r: r.port)
    return results
```
**Lines 192–193.** Because completion order is arbitrary, sort the collected
results back into ascending port order for stable, readable output.

---

## `print_human()` — the table

```python
def print_human(target: str, ip: str, results: list[Result],
                elapsed: float, show_all: bool) -> None:
```
**Lines 199–200.** Renders the human-readable report. Returns nothing; it prints.

```python
    fam = "IPv6" if ":" in ip else "IPv4"
```
**Line 201.** Cheap family detection for the header: a colon in the address means
IPv6. (IPv4 dotted-quads never contain colons.)

```python
    header = f"TCP connect scan of {target} ({ip}, {fam})"
    print(header)
    print("-" * len(header))
```
**Lines 202–204.** Build the header line, print it, then print a rule of hyphens
exactly as long as the header — `"-" * len(header)` repeats the string, so the
underline always matches the title width.

```python
    shown = 0
    for r in results:
        if r.state == CLOSED and not show_all:
            continue
        shown += 1
```
**Lines 205–209.** Iterate results, counting how many we actually display. By
default closed ports are skipped (they're noise); `--all` (`show_all=True`)
includes them. `shown` lets us detect "nothing interesting" afterwards.

```python
        line = f"{r.port:>6}/tcp  {r.state:<9}"
```
**Line 210.** Format a row. `:>6` right-aligns the port in a 6-wide field (so
ports line up in a column); `:<9` left-aligns the state in a 9-wide field (so the
columns after it line up regardless of `open`/`closed`/`filtered` length).

```python
        if r.rtt_ms is not None:
            line += f" {r.rtt_ms:>6.1f}ms"
```
**Lines 211–212.** Append RTT only when present (open ports). `:>6.1f` =
right-aligned, 6 wide, one decimal.

```python
        if r.banner:
            line += f"  {r.banner}"
        print(line)
```
**Lines 213–215.** Append the banner if we have one, then emit the row.

```python
    counts = {OPEN: 0, CLOSED: 0, FILTERED: 0}
    for r in results:
        counts[r.state] += 1
```
**Lines 217–219.** Tally every result by state for the summary line (this counts
*all* results, including closed ones hidden from the table).

```python
    if shown == 0:
        print("(no open/filtered ports)")
```
**Lines 220–221.** If nothing was displayed, say so explicitly rather than
leaving a blank gap.

```python
    print("-" * len(header))
    print(f"{len(results)} ports scanned in {elapsed:.2f}s  |  "
          f"open {counts[OPEN]}  closed {counts[CLOSED]}  "
          f"filtered {counts[FILTERED]}")
```
**Lines 222–225.** Closing rule, then a one-line summary: total ports, wall-clock
time to two decimals, and the per-state counts. The string spans three adjacent
literals which Python concatenates automatically.

---

## `print_json()` — machine-readable output

```python
def print_json(target: str, ip: str, results: list[Result],
               elapsed: float) -> None:
```
**Lines 228–229.** The `--json` alternative to the table — for piping into other
tooling.

```python
    out = {
        "target": target,
        "address": ip,
        "elapsed_s": round(elapsed, 3),
        "results": [asdict(r) for r in results],
    }
```
**Lines 230–235.** Assemble a single top-level dict. `asdict(r)` turns each
`Result` dataclass into a plain dict, so the comprehension produces a JSON-ready
list of objects. Note JSON output includes *every* result (closed ones too) —
the consumer filters, not us.

```python
    print(json.dumps(out, indent=2))
```
**Line 236.** Serialise with 2-space indentation for readability and print.

---

## `build_parser()` — the CLI definition

```python
def build_parser() -> argparse.ArgumentParser:
```
**Line 242.** Factory that constructs and returns the argument parser. Kept
separate from `main()` so it can be unit-tested in isolation.

```python
    p = argparse.ArgumentParser(
        prog="tcpscan.py",
        description="Stdlib-only threaded TCP connect scanner. "
                    "Authorized testing only.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
```
**Lines 243–248.** Create the parser. `prog` sets the name shown in help/usage;
`description` is the blurb; `RawDescriptionHelpFormatter` stops argparse from
re-wrapping the description text so any intentional formatting survives.

```python
    p.add_argument("target", help="hostname or IP (IPv4/IPv6)")
```
**Line 249.** The one **positional** argument — required, no flag.

```python
    p.add_argument("-p", "--ports", default="common", help=...)
```
**Lines 250–252.** Optional ports argument with both short and long forms;
defaults to the `common` set when omitted.

```python
    p.add_argument("-t", "--timeout", type=float, default=1.0, help=...)
    p.add_argument("-w", "--workers", type=int, default=100, help=...)
```
**Lines 253–256.** `type=float`/`type=int` makes argparse parse and validate the
value automatically (a non-number errors out cleanly). Sensible defaults: 1 s
timeout, 100 concurrent workers.

```python
    p.add_argument("--banners", action="store_true", help=...)
```
**Lines 257–258.** A boolean flag. `store_true` means presence → `True`, absence
→ `False`; it takes no value.

```python
    p.add_argument("--banner-bytes", type=int, default=256, help=...)
```
**Lines 259–260.** Max bytes to read per banner. Argparse exposes the hyphenated
flag as `args.banner_bytes` (hyphen → underscore).

```python
    p.add_argument("-4", dest="family", action="store_const", const="4", help=...)
    p.add_argument("-6", dest="family", action="store_const", const="6", help=...)
```
**Lines 261–264.** Two flags that write to the *same* destination (`dest="family"`).
`store_const` sets `family` to the given `const` string when the flag is present,
so `-4` → `"4"` and `-6` → `"6"`. The last one specified wins.

```python
    p.add_argument("--shuffle", action="store_true", help=...)
    p.add_argument("--all", action="store_true", help=...)
    p.add_argument("--json", action="store_true", help=...)
```
**Lines 265–270.** Three more boolean flags: randomise order, show closed ports,
emit JSON.

```python
    p.set_defaults(family="auto")
    return p
```
**Lines 271–272.** If neither `-4` nor `-6` was given, `family` defaults to
`"auto"` (let resolution pick). Return the configured parser.

---

## `main()` — wiring it together

```python
def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
```
**Lines 275–276.** Entry point. Accepting `argv` (defaulting to `None`, which
makes argparse read `sys.argv`) means tests can call `main(["host", "-p", "80"])`
directly. Returns an `int` exit code.

```python
    if args.workers < 1:
        sys.exit("[!] --workers must be >= 1")
    if args.timeout <= 0:
        sys.exit("[!] --timeout must be > 0")
```
**Lines 278–281.** Guard against nonsensical numeric inputs argparse can't catch
on its own (it validated *type*, not *range*). `sys.exit(str)` prints the message
to stderr and exits non-zero.

```python
    ports = parse_ports(args.ports)
    if not ports:
        sys.exit("[!] no ports to scan")
```
**Lines 283–285.** Parse the port spec; bail if it somehow yielded nothing.

```python
    af, ip = resolve(args.target, args.family)
```
**Line 287.** Resolve the target once, getting back the family and IP that the
sockets and header will use.

```python
    t0 = time.monotonic()
    results = scan(
        af, ip, ports,
        timeout=args.timeout, workers=min(args.workers, len(ports)),
        grab=args.banners, banner_bytes=args.banner_bytes,
        shuffle=args.shuffle,
    )
    elapsed = time.monotonic() - t0
```
**Lines 289–296.** Time the scan with a monotonic clock. Note
`min(args.workers, len(ports))`: never spin up more threads than there are ports,
so a 7-port scan doesn't create 100 idle workers. All the keyword-only arguments
are passed by name.

```python
    if args.json:
        print_json(args.target, ip, results, elapsed)
    else:
        print_human(args.target, ip, results, elapsed, args.all)
    return 0
```
**Lines 298–302.** Dispatch to the chosen renderer, then return `0` (success).

---

## Module entry guard

```python
if __name__ == "__main__":
```
**Line 305.** True only when the file is run directly (`python3 tcpscan.py`), not
when imported. This is what lets the file double as both a script and an
importable module (so `parse_ports`, `scan_port`, etc. can be reused/tested).

```python
    try:
        raise SystemExit(main())
```
**Lines 306–307.** Run `main()` and use its return value as the process exit
code. `raise SystemExit(n)` is the idiomatic way to exit with code `n` — `0`
here means success.

```python
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        raise SystemExit(130)
```
**Lines 308–310.** Catch Ctrl-C so it produces a tidy stderr message instead of a
noisy traceback. Exit code `130` is the Unix convention for "terminated by
SIGINT" (128 + signal 2).

---

### Two honest housekeeping notes
- **Line 28 (`import ipaddress`)** and **line 35 (`Iterable`)** are imported but
  not used in the current code. Safe to delete, or leave as hooks for the
  CIDR/multi-host expansion they were intended for.
