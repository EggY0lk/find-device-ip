# Network Discovery GUI (Rust)

A Windows-native desktop GUI for discovering self-addressing devices (routers, managed switches, APs) directly over Ethernet using Layer-2 ARP probes, even when the PC is on a mismatched or unknown subnet.

This project is the GUI companion to `EggY0lk/network-discovery-cli` (the Python CLI). It uses **egui/eframe** (native Windows GUI, no browser, single binary) and performs ARP discovery via raw pcap/socket operations on Windows (Npcap required).

## Features (in progress)

- [x] Tokyo Night dark theme
- [ ] Adapter enumeration via netsh (friendly names + Npcap devices)
- [ ] ARP scan engine (0.0.0.0 sender, .253/.254 fallback, passive listener integration)
- [ ] Live results table with source type and discovery stage
- [ ] Full-range opt-in and --all aggregation

## Build

Requirements:
- Windows 11
- Rust (stable toolchain)
- Npcap (for raw Ethernet operations, when live scanning is wired in)

Build:
```sh
cargo build --release
```
Run:
```sh
cargo run
```
or launch `target/release/network-discovery-gui.exe` as Administrator.

## How it works (planned architecture)

1. Enumerate adapters (Windows: `netsh interface ip show interfaces` for friendly names; pcap device list for Npcap).
2. Send ARP probes with sender IP `0.0.0.0`; fall back to fake sender `.253` then `.254`.
3. Passive listener captures gratuitous ARP, LLDP, CDP, IP broadcasts on the wire.
4. Collect and deduplicate hits by MAC; optionally aggregate all IPs per device.

## Testing

- `cargo test` for logic unit tests (packet construction, fallback order, own-MAC exclusion).
- `rust-anything spec check` for approved CLI cases (currently placeholder).
- Real-device validation: run as Administrator with Npcap, plug directly into the target device on a different subnet, and verify discovery.

## Testing note

The current build includes a simulated result (the gateway found during CLI cross-subnet testing). The live ARP engine integration is next — after that, the results table will populate from real pcap captures.

## Out of scope

- Cross-platform GUI outside Windows.
- DHCP server / complex routing management.

## Open questions
- [ ] Should GUI include adapter IP reconfiguration (change static/dynamic on the wire) as a main feature?
