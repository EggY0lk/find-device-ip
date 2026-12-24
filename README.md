<div style="background:#1a1b26;border:1px solid #3b4261;border-radius:8px;padding:16px 20px;color:#c0caf5;font-family:system-ui,-apple-system,Segoe UI,sans-serif;">
  <h1 style="margin:0 0 8px;color:#7aa2f7;font-size:28px;">🌃 network-discovery-cli</h1>
  <p style="margin:0;color:#a9b1d6;">ARP-probe LAN device discovery — CLI (Python/Scapy) + native GUI (Rust/egui).</p>
</div>

> **Tokyo Night-styled.** Palette: bg `#1a1b26`, surface `#24283b`, fg `#c0caf5`, muted `#a9b1d6`, blue `#7aa2f7`, purple `#bb9af7`, green `#9ece6a`, yellow `#e0af68`, red `#f7768e`.

> ⚠️ **Spike-grade software.** The repo began as an assumption-validating spike (`spikes/arp-discovery-validation/`). The CLI below (`src/discover/cli.py`) is the build artifact those spikes inform; it is not production service discovery.

## What it does

Sends ARP "who-has" probes (default sender IP `0.0.0.0`, RFC 5227-style Address Conflict Detection) to targets on a LAN, listens passively for ARP replies/LLDP/CDP/IP-broadcast clues in parallel, and reports which devices answered. Stops on the first hit unless `--all` is given; `--full-range` also scans router-ish addresses (`.1`/`.254` of every /24) across `192.168/16`.

Two interfaces:

1. **CLI** — `src/discover/cli.py` (Python + Scapy), works on Windows/Linux/macOS.
2. **GUI** — `gui/` (Rust + egui/eframe), native Windows desktop app. Currently has the UI shell; the live ARP engine integration is next.

## Requirements

- **Windows** — **Npcap** required for live L2 send/sniff (install with **WinPcap API compatibility mode**); without Npcap the live scan path is unavailable.
- Python 3.9+ + `scapy` (`py -3.12 -m pip install scapy`)
- **Administrator** — raw layer-2 send/sniff needs elevation
- For the GUI: Rust (stable) + `cargo`

## CLI Usage

Run from the repo root (src layout, not installed):

```powershell
# list adapters and exit (0)
py -3.12 src/discover/cli.py --list

# probe default targets on adapter index 0
py -3.12 src/discover/cli.py --iface 0

# explicit targets, plus full 192.168/16 range, report every hit, 12s scan
py -3.12 src/discover/cli.py --iface 0 --target-ips 10.0.0.1,192.168.1.1 --full-range --all --timeout 12

# quiet: suppress the "Selected:" echo, print only results
py -3.12 src/discover/cli.py --iface 0 --quiet
```

### CLI Flags

| Flag | Meaning | Default |
|------|---------|---------|
| `--list` | List adapters (index, friendly name, NPF device, IPv4, MAC, usable) and exit | off |
| `--iface` | Adapter to probe: index (from `--list`) or device name, case-insensitive; required unless `--list` | required |
| `--target-ips` | Comma-separated IPs to probe; replaces the default targets | common defaults |
| `--full-range` | Also scan `.1`/`.254` of every /24 in `192.168/16` | off |
| `--all` | Don't stop on the first hit; report every device found (grouped by MAC) | off |
| `--timeout` | Total scan time in seconds | `30` |
| `--quiet` | Suppress progress; print only results | off |

Common defaults probed when `--target-ips` is omitted:
`192.168.0.1, 192.168.1.1, 10.0.0.1, 10.0.1.1, 172.16.0.1, 192.168.2.1, 192.168.100.1, 192.168.1.254`

### CLI Output

A hit prints as `IP MAC source stage`, e.g.:

```
192.168.1.1 aa:bb:cc:dd:ee:ff ARP reply common defaults
192.168.1.2 11:22:33:44:55:66 passively heard explicit targets
```

With `--all`, hits are grouped by MAC (one device may hold several IPs):

```
aa:bb:cc:dd:ee:ff
    192.168.1.1 ARP reply common defaults
    192.168.1.2 ARP reply explicit targets
```

When nothing is found, a scanned report (adapters + ranges) is printed instead.

### CLI Exit codes

| Code | Meaning |
|------|---------|
| `0` | `--list` listed adapters, or the scan found at least one device (hits printed) |
| `1` | Scan found nothing (scanned report printed), or an adapter/error failure occurred |
| `2` | Argument error (raised by argparse itself) |

## GUI (Rust / egui)

The `gui/` subdirectory is a native Windows desktop app built with egui/eframe (Tokyo Night dark theme). It is intended to wrap the same discovery engine: adapter picker, target IP / full-range / --all toggles, timeout, Start Scan / Clear Results, and a results table (IP, MAC, source type, discovery stage).

**Status:** UI shell complete (compiles clean). Live ARP engine integration is next — the GUI will consume the same logic as the Python CLI (pcap/pnet on Windows with Npcap).

Build the GUI:

```sh
cd gui
cargo build --release
```
Run: `target/release/network-discovery-gui.exe` (as Administrator when scanning).

## Spike background

The first spike (`spikes/arp-discovery-validation/`) answers whether managed switches/APs/routers answer an ARP "who-has" whose sender IP is `0.0.0.0`, at what packets/scapy burst rate, and which adapters are usable. See [`spikes/arp-discovery-validation/README.md`](spikes/arp-discovery-validation/README.md) and [`docs/intent/network-discovery-cli.md`](docs/intent/network-discovery-cli.md).

## License

Not yet licensed — spike-grade repository.
