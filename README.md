# find-device-ip

Find a directly connected device's IP and MAC with ARP — a Python/Scapy CLI, plus a small Windows GUI that drives it.

[![Windows](https://img.shields.io/badge/OS-Windows_11-1a1b26?style=for-the-badge&logo=windows11&logoColor=7aa2f7&labelColor=1a1b26&color=334468)](https://github.com/EggY0lk/find-device-ip/releases)
[![Python](https://img.shields.io/badge/Python-3.9%2B-1a1b26?style=for-the-badge&logo=python&logoColor=bb9af7&labelColor=1a1b26&color=4f4168)](https://www.python.org/)
[![Scapy](https://img.shields.io/badge/Scapy-ARP%2FIPv4-1a1b26?style=for-the-badge&labelColor=1a1b26&color=4f4168)](https://scapy.net/)

> **Prototype, not production service discovery.** The CLI is complete and covered by 40 unit tests (all mocked — no live packets are sent), but it is the build artifact of an assumption-validating spike (`spikes/arp-discovery-validation/`). It is ARP/IPv4 only, only sees devices on the same broadcast domain, and does no LLDP/CDP/mDNS/SSDP parsing.

## What it does

Sends ARP "who-has" probes for target IPs on one adapter and reports what answers:

- Sender IP `0.0.0.0` first (an RFC 5227-style Address Conflict Detection probe), then `<target subnet>.253` and `<target subnet>.254` if nothing comes back.
- Listens on that same adapter for ARP and IPv4 broadcast frames while probing, so gratuitous ARP and other broadcasts are caught passively.
- Stops at the first hit by default; `--all` keeps going until the timeout and groups hits by MAC.
- Excludes its own MAC and `0.0.0.0` from results.

ARP is link-local — routers don't forward it — so only devices on the same broadcast domain (same L2 segment/subnet) can be found. Passive hits are not always replies to a probe: any ARP or IPv4 broadcast frame's source is recorded, so unrelated broadcast traffic can show up as `passively heard`.

### Requirements

- **From source:** Python 3.9+ and [Scapy](https://scapy.net/).
- **Windows:** [Npcap](https://npcap.com/) installed with *WinPcap API-compatible mode* enabled, and an elevated (Administrator) shell — raw Layer-2 send/sniff need both.
- **Building the GUI from source:** also a stable Rust toolchain (eframe 0.31).
- **Prebuilt binaries:** nothing to install beyond Npcap on Windows — see [Releases](#releases).

## Install and run

### Prebuilt Windows binaries

Download `find-device-ip.exe` and `find-device-ip-gui.exe` from the [latest release](https://github.com/EggY0lk/find-device-ip/releases/latest) and put them in the same folder — the GUI launches the CLI exe sitting next to it. Then run the GUI as Administrator, or use the CLI directly:

```powershell
.\find-device-ip.exe --list
.\find-device-ip.exe --iface 0
```

### From source

```powershell
python -m pip install -r requirements.txt
python src/discover/cli.py --list
```

Or install the `find-device-ip` command (pulls in Scapy):

```powershell
python -m pip install .
find-device-ip --list
```

Running `python src/discover/cli.py` from a checkout needs no package install — just the requirements above.

## CLI

```powershell
python src/discover/cli.py --list
python src/discover/cli.py --iface 0
python src/discover/cli.py --iface Ethernet --full-range
python src/discover/cli.py --iface 0 --target-ips 10.0.0.1,192.168.1.1 --all --timeout 12
python src/discover/cli.py --iface 0 --quiet
```

With a release build, replace `python src/discover/cli.py` with `.\find-device-ip.exe`.

### CLI flags

| Flag | Meaning | Default |
|------|---------|---------|
| `--list` | List adapters (index, friendly name, Npcap device, IPv4, MAC, usable) and exit. Exits `1` if Scapy sees none (usually Npcap missing). | off |
| `--iface` | Adapter to probe: index from `--list`, or an exact case-insensitive match on friendly name or device name (a partial match is tried against the device name only). Required unless `--list`. An unusable adapter (no real MAC / no non-loopback IPv4) is rejected with exit `1`. | required |
| `--target-ips` | Comma-separated IPv4 addresses to probe; replaces the default targets. Invalid addresses are an argument error (exit `2`). | common defaults |
| `--full-range` | Also probe every `.1`/`.254` in `192.168.0.0/16`, then the rest of that /16. Time-boxed by `--timeout`, so it covers as much as fits — it does not finish the /16. | off |
| `--all` | Don't stop at the first hit; keep probing/listening until `--timeout` and group results by MAC. | off |
| `--timeout` | Total scan time in seconds (float). Must be greater than `0`. | `30` |
| `--quiet` | Hide the `Selected: ...` line. | off |

Common defaults probed when `--target-ips` is omitted — eight common gateway addresses, not every host in your subnet:

`192.168.0.1, 192.168.1.1, 10.0.0.1, 10.0.1.1, 172.16.0.1, 192.168.2.1, 192.168.100.1, 192.168.1.254`

### CLI output

Each hit is one line: `IP MAC source stage`.

```
192.168.1.1 aa:bb:cc:dd:ee:ff ARP reply common defaults
192.168.1.50 11:22:33:44:55:66 passively heard passive
```

With `--all`, hits are grouped by MAC (one device may hold several IPs); entries are indented by four spaces:

```
aa:bb:cc:dd:ee:ff
    192.168.1.1 ARP reply common defaults
    192.168.1.2 ARP reply explicit targets
```

`source` is `ARP reply` for a direct answer to a probe, or `passively heard` for a frame captured while listening. `stage` is the probe batch that produced it (`common defaults`, `explicit targets`, `192.168/16 gateways`, `192.168/16 rest`); passive captures are labelled `passive` rather than the batch stage.

When nothing is found, a scanned report is printed instead:

```
No devices found.
Adapter: Ethernet mac=aa:bb:cc:dd:ee:ff
Range: common defaults: 8 targets
```

Range counts reflect targets actually sent before the deadline, so they can be smaller than a stage's full size with `--full-range`.

### CLI exit codes

| Code | Meaning |
|------|---------|
| `0` | `--list` listed adapters, or the scan found at least one device |
| `1` | Scan found nothing (report printed), or adapter/scan failure (bad `--iface`, missing Npcap, not elevated) |
| `2` | Argument error from argparse (missing `--iface`, invalid IPv4 in `--target-ips`, `--timeout` ≤ 0) |

## GUI

A Windows front end (egui/eframe) that runs `find-device-ip.exe` from its own folder and shows the CLI's combined stdout/stderr. It does not capture packets itself — all ARP work happens in the CLI.

- Adapter field: index or friendly name (pass `--iface`).
- Target IPs, `Full 192.168/16`, `Find all`, and timeout in seconds map to `--target-ips`, `--full-range`, `--all`, and `--timeout`.
- `List adapters` runs `--list`; on startup it also runs `--list` so the output pane shows the available adapters.
- On scan it launches the CLI with a hidden console window and UTF-8 output.

Both executables must be in the same folder, and the GUI must run as Administrator (the CLI needs it). Build from source:

```powershell
python -m PyInstaller --onefile --name find-device-ip --paths src --collect-submodules scapy src/discover/cli.py
cargo build --release --manifest-path gui/Cargo.toml
```

That produces `dist/find-device-ip.exe` and `gui/target/release/find-device-ip-gui.exe`. See [README.rust-gui.md](README.rust-gui.md) for the GUI's current limits.

## Releases

Push any tag matching `v*` and [.github/workflows/release.yml](.github/workflows/release.yml) runs the test suite on Ubuntu, then builds both Windows executables on Windows and uploads them as release assets (no ZIP):

```sh
git tag v0.1.2
git push origin v0.1.2
```

Latest: [v0.1.1](https://github.com/EggY0lk/find-device-ip/releases/tag/v0.1.1), containing `find-device-ip.exe` and `find-device-ip-gui.exe`.

## Development

```powershell
python -m pip install -r requirements.txt pytest
python -m pytest tests
```

40 tests, all mocked — no live packets, no Npcap, no adapters required. The release workflow re-runs them on every tag.

## Spike background

`spikes/arp-discovery-validation/` tested whether managed switches/APs/routers answer an ARP "who-has" whose sender IP is `0.0.0.0`, at what send rate, and which adapters are usable. It confirmed adapter listing, probe construction, dry-run and burst timing; it did **not** confirm live replies, because Npcap was not installed on the machine that ran it. That is why the CLI tries `.253`/`.254` senders as a fallback. See [the spike README](spikes/arp-discovery-validation/README.md) and [the statement of intent](docs/intent/find-device-ip.md).

## Known limitations

- ARP/IPv4 only, and only within one broadcast domain; no routed subnets, IPv6, DHCP, or adapter reconfiguration.
- Passive results can be unrelated broadcast traffic, not just devices that answered a probe.
- No LLDP/CDP/mDNS/SSDP parsing, no retries, no reliability guarantees, no service discovery beyond "this IP answered ARP".
- Windows-first: Npcap and Administrator are required to send/sniff. Linux/macOS adapter listing may work via Scapy but is untested and unsupported.

## License

Not yet licensed — there is no LICENSE file.

---

🤖 This project was developed with AI assistance.
