# tcpscan

A dependency-free, threaded **TCP connect scanner** in a single Python file.
No `pip install`, no root, no nmap — just the standard library.

> **Why this repo exists:** it's a demo. The whole thing — working code, a
> line-by-line explainer, and this README — was built in a few minutes of
> back-and-forth with an LLM. It's here to show what that workflow actually
> produces: not a toy snippet, but something with a real CLI, concurrency,
> IPv6, banner grabbing, JSON output, and honest caveats baked in. Read the
> code; judge for yourself.

```
TCP connect scan of scanme.example (203.0.113.10, IPv4)
-------------------------------------------------------
    22/tcp  open         18.4ms  SSH-2.0-OpenSSH_9.6p1 Ubuntu
    80/tcp  open         19.1ms  HTTP/1.1 200 OK Server: nginx
   443/tcp  open         20.0ms
  8080/tcp  filtered
-------------------------------------------------------
30 ports scanned in 0.41s  |  open 3  closed 26  filtered 1
```

---

## Features

- **Zero dependencies.** Pure Python standard library. Runs anywhere Python 3.8+ runs.
- **No privileges required.** It's a *connect* scan (`connect_ex`), so no raw sockets, no root/admin.
- **Threaded.** `ThreadPoolExecutor` turns a full-range sweep from hours into seconds — port scanning is I/O-bound, so threads are the right tool.
- **IPv4 and IPv6.** Resolution via `getaddrinfo`; force a family with `-4` / `-6` or let it auto-pick.
- **Flexible port specs.** `22,80,443`, ranges `1-1024`, mixes `80,8000-8100`, or named sets (`common`, `top100`).
- **Optional banner grabbing.** Best-effort service fingerprint on open ports (`--banners`). Off by default.
- **Two output modes.** A readable table, or `--json` for piping into the rest of your tooling.
- **Honest about its limits.** Clear, unambiguous state logic and documented caveats (see below).

---

## Quick start

No installation. Clone (or just download the one file) and run:

```bash
git clone https://github.com/<you>/tcpscan.git
cd tcpscan
python3 tcpscan.py <target>
```

Scan a host with the default high-signal port set:

```bash
python3 tcpscan.py scanme.example
```

---

## Usage

```
usage: tcpscan.py [-h] [-p PORTS] [-t TIMEOUT] [-w WORKERS] [--banners]
                  [--banner-bytes BANNER_BYTES] [-4] [-6] [--shuffle] [--all]
                  [--json]
                  target
```

| Flag | Description | Default |
|------|-------------|---------|
| `target` | Hostname or IP (IPv4/IPv6) | — (required) |
| `-p, --ports` | `22,80,443` · `1-1024` · `80,8000-8100` · `common` · `top100` | `common` |
| `-t, --timeout` | Per-connection timeout, seconds | `1.0` |
| `-w, --workers` | Concurrent connections | `100` |
| `--banners` | Grab a short banner from open ports (noisier) | off |
| `--banner-bytes` | Max bytes to read per banner | `256` |
| `-4` / `-6` | Force IPv4 / IPv6 | auto |
| `--shuffle` | Randomise port order | off |
| `--all` | Show closed ports too | hidden |
| `--json` | Emit JSON instead of the table | table |

### Examples

```bash
# Common ports, with banners
python3 tcpscan.py 203.0.113.10 --banners

# A specific range, faster timeout, more workers
python3 tcpscan.py 203.0.113.10 -p 1-1024 -t 0.5 -w 200

# Mixed spec, IPv6 forced, JSON out for a pipeline
python3 tcpscan.py target.example -p 22,80,443,8000-8100 -6 --json

# Gateway/perimeter sweep — the "why is that open?" ports
python3 tcpscan.py 192.168.1.1 -p 22,23,53,80,443,1900,7547,8080,8443 --banners --all
```

### JSON output

```json
{
  "target": "203.0.113.10",
  "address": "203.0.113.10",
  "elapsed_s": 0.41,
  "results": [
    { "port": 22,  "state": "open",     "rtt_ms": 18.4, "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu" },
    { "port": 80,  "state": "open",     "rtt_ms": 19.1, "banner": "HTTP/1.1 200 OK Server: nginx" },
    { "port": 443, "state": "open",     "rtt_ms": 20.0, "banner": null },
    { "port": 8080,"state": "filtered", "rtt_ms": null, "banner": null }
  ]
}
```

---

## How state is decided

| Result of the connect | State |
|---|---|
| Handshake completes (errno `0`) | **open** |
| Connection refused (`ECONNREFUSED`, a RST) | **closed** |
| Timeout / unreachable / late reset | **filtered** |

Closed ports are hidden by default to cut noise; add `--all` to see them.

---

## Port sets

- **`common`** — small, fast, high-signal: the services you actually expect on an estate (SSH, web, RDP, SMB, databases…) plus a few offensive-tooling defaults worth flagging (`50050` Cobalt Strike, `4444` Metasploit, `1080` SOCKS).
- **`top100`** — a trimmed, nmap-style wider sweep.

Both are plain lists at the top of the file — edit to taste.

---

## Read this before you trust the output

This tool is deliberately simple and honest about what it can and can't tell you.

- **It is not stealthy.** A connect scan completes the *full* TCP handshake, so every open port lands in the target's application and firewall logs as a genuine inbound connection. This is fine for authorised, non-covert work; it is not a SYN scan.
- **`filtered` is ambiguous by design.** A silently-dropped SYN and a host that's merely slow look *identical* from the client side. Treat `filtered` as "no clean answer", not "definitely a firewall".
- **Intercepting proxies will lie to you.** If you run *any* connect scanner from behind a transparent/intercepting proxy, the proxy often accepts the TCP connect locally before deciding whether to forward it — so every port reads **open**. That's a false positive from the network path, not the target. Always know where your scan traffic actually egresses. (This one bit us live while building the repo — hence the warning.)
- **It's a teaching/triage tool, not an nmap replacement.** No SYN scan, no UDP, no service-version probes, no OS detection, no scripting engine. For serious assessment work, reach for purpose-built tooling.

---

## Legal / authorised use only

Port scanning systems you do not own or have **explicit written permission** to
test may be illegal in your jurisdiction (in the UK, see the Computer Misuse Act
1990). You are solely responsible for ensuring you are authorised to scan any
target. This software is provided for legitimate security testing, education,
and research. The authors accept no liability for misuse.

---

## Requirements

- Python **3.8+** (uses `from __future__ import annotations`; runs on 3.8 through current).
- That's it. No third-party packages.

---

## The "built by an LLM in minutes" bit

This started as a ~30-line stdlib port scanner. In a short conversation it grew
into the version here — threading, IPv6, a real argparse CLI, port-spec parsing,
banner grabbing, JSON output — each step reviewed, tested against a live local
listener, and documented. A companion `tcpscan_explained.md` walks through
**every line** of the code.

The point isn't that the LLM invented anything novel. It's the *speed of going
from idea to a tested, documented, honestly-caveated tool* — and that the
caveats above (the proxy false-positive, the ambiguity of `filtered`, the
non-stealth handshake) are exactly the kind of operational nuance that separates
a useful tool from a misleading one. That nuance is the interesting part.

---

## License

MIT — do what you like, no warranty. See [`LICENSE`](LICENSE).
