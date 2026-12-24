# find-device-ip GUI (Rust)

A small Windows GUI front end for the `find-device-ip` CLI. It is built with **egui/eframe** (native Windows window, single binary) and does **no ARP work itself**: it launches `find-device-ip.exe` from its own folder and displays that process's combined stdout/stderr.

## Status

- Working: builds with cargo, and `find-device-ip-gui.exe` is shipped in releases [v0.1.0](https://github.com/EggY0lk/find-device-ip/releases/tag/v0.1.0) and [v0.1.1](https://github.com/EggY0lk/find-device-ip/releases/tag/v0.1.1) alongside the CLI.
- Not implemented: live packet capture inside the GUI, a live results table, packet-rate stats, or adapter/IP reconfiguration. There is no simulated output — the GUI shows real CLI output, which in turn needs Npcap and Administrator to find anything.

## Requirements

- Windows, with [Npcap](https://npcap.com/) installed in *WinPcap API-compatible mode*.
- `find-device-ip.exe` in the same folder as the GUI executable.
- Administrator privileges (the CLI needs them for raw Layer-2 send/sniff).
- Building from source: stable Rust toolchain (eframe 0.31) plus Python/Scapy for the CLI.

## Run

Download both executables from the [latest release](https://github.com/EggY0lk/find-device-ip/releases/latest) into one folder, then start `find-device-ip-gui.exe` as Administrator. On launch it runs `--list` and shows the adapters it can see.

## Build

```powershell
# CLI (same command the release workflow uses)
python -m PyInstaller --onefile --name find-device-ip --paths src --collect-submodules scapy src/discover/cli.py

# GUI front end
cargo build --release --manifest-path gui/Cargo.toml
```

Outputs: `dist/find-device-ip.exe` and `gui/target/release/find-device-ip-gui.exe`. Put them in the same folder before running the GUI.

## What the GUI does

| GUI control | CLI flag |
|-------------|----------|
| Adapter (index or name) | `--iface` |
| Target IPs (optional) | `--target-ips` |
| Full 192.168/16 | `--full-range` |
| Find all | `--all` |
| Timeout (s) | `--timeout` |
| List adapters | `--list` |

It passes `--iface`, `--timeout`, and any of `--target-ips`, `--full-range`, `--all` that are set, and sets `PYTHONIOENCODING=utf-8` with a hidden console window on Windows.

## Out of scope

- Live scanning/capture inside the GUI (the CLI does that).
- Cross-platform GUI outside Windows.
- DHCP server or routing management.
