# find-device-ip

Find a directly connected device's IP and MAC with ARP: Python CLI plus a Windows GUI.

> ⚠️ **Spike-grade software.** The repo began as an assumption-validating spike (`spikes/arp-discovery-validation/`). The CLI below (`src/discover/cli.py`) is the build artifact those spikes inform; it is not production service discovery.

## What it does

Probes targets with ARP (sender `0.0.0.0`, then `.253` and `.254` of the target's /24) while listening for ARP and IPv4 broadcasts. Stops at the first hit unless `--all`. LLDP/CDP are not parsed.

## Requirements

- Python 3 (only to run from source)
- Windows: [Npcap](https://npcap.com/) in WinPcap API-compatible mode
- Administrator (or root) rights
- GUI only: Rust stable

Releases include `find-device-ip.exe` (CLI) and `find-device-ip-gui.exe`, so Python and Rust are not needed. Npcap still is. The GUI needs `find-device-ip.exe` in the same folder.

## CLI Usage

Run from the repo root:

```powershell
python -m pip install -r requirements.txt

python src/discover/cli.py --list
python src/discover/cli.py --iface 0
python src/discover/cli.py --iface Ethernet --full-range
python src/discover/cli.py --iface 0 --target-ips 10.0.0.1,192.168.1.1 --all --timeout 12
python src/discover/cli.py --iface 0 --quiet
```

With a release build, replace `python src/discover/cli.py` with `.\find-device-ip.exe`.

### CLI Flags

| Flag | Meaning | Default |
|------|---------|---------|
| `--list` | List adapters (index, friendly name, NPF device, IPv4, MAC, usable) and exit | off |
| `--iface` | Adapter to probe: index (from `--list`), friendly name or device name, case-insensitive; required unless `--list` | required |
| `--target-ips` | Comma-separated IPs to probe; replaces the default targets | common defaults |
| `--full-range` | Also scan `192.168/16`: `.1`/`.254` first, then the rest, as far as the timeout allows | off |
| `--all` | Don't stop on the first hit; report every device found (grouped by MAC), listening for the whole timeout | off |
| `--timeout` | Total scan time in seconds | `30` |
| `--quiet` | Hide the selected-adapter line | off |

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

## GUI

A front end that runs `find-device-ip.exe` and shows its output. Run it as Administrator.

```powershell
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --onefile --name find-device-ip --paths src --collect-submodules scapy src/discover/cli.py
cargo build --release --manifest-path gui/Cargo.toml
copy dist\find-device-ip.exe gui\target\release\
.\gui\target\release\find-device-ip-gui.exe
```

## Release

Push a tag such as `v0.1.0`; `.github/workflows/release.yml` tests, builds and publishes both Windows `.exe` files.

```sh
git tag v0.1.0
git push origin v0.1.0
```

## Spike background

The first spike (`spikes/arp-discovery-validation/`) answers whether managed switches/APs/routers answer an ARP "who-has" whose sender IP is `0.0.0.0`, at what packets/scapy burst rate, and which adapters are usable. See [`spikes/arp-discovery-validation/README.md`](spikes/arp-discovery-validation/README.md) and [`docs/intent/find-device-ip.md`](docs/intent/find-device-ip.md).

## License

Not yet licensed — spike-grade repository.
