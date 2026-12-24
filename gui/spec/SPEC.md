# Network Discovery GUI (Rust + Native Windows GUI / eframe)

A fast, lightweight native desktop application for Windows to discover self-addressing devices (routers, managed switches, APs) directly over Ethernet using Layer-2 ARP probes (with `0.0.0.0` sender and `.253`/`.254` fallback) and passive listener monitoring (gratuitous ARP, LLDP, CDP, IP broadcasts), even when the PC is on a mismatched or unknown subnet.

## Inputs
- User-selected network adapter (enumerated via Scapy / Windows network interfaces / netsh friendly name resolution).
- Optional target IP list or `--full-range` opt-in (`192.168.0.0/16`).
- Scan timeout and `--all` hit aggregation toggle.

## Outputs
- Interactive native GUI window with dark theme (Tokyo Night aesthetic).
- Live adapter dropdown showing friendly names (e.g. "Ethernet", "Wi-Fi") alongside Npcap NPF devices.
- Scan results grid/list displaying discovered devices (IP, MAC address, discovery source type: `ARP reply` or `passively heard`, stage).
- Status bar reporting scan progress, packet send rate (packets/sec), and scanned range summaries.

## Errors
- Warns or exits gracefully if Npcap / WinPcap API is missing or if run without Administrator privileges (required for raw Layer-2 socket operations on Windows).
- Clear error dialogs if adapter binding fails or scan parameters are invalid.

## Out of scope
- Cross-platform GUI outside Windows (core CLI works cross-platform, but native Windows GUI targets Windows UAC / Npcap / netsh).
- DHCP server or complex network routing management.

## Open questions
- [x] Should it be a native Windows GUI app using native windows gui / eframe? [yes, egui/eframe or native-windows-gui as established in EggY0lk repos]
