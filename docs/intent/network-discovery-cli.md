# Statement of Intent — network-discovery-cli

## Purpose

`network-discovery-cli` is a command-line tool for validating LAN device discovery: probing devices on the local network and reporting which respond.

The project begins as a spike-driven effort rooted in `spikes/arp-discovery-validation/`, which validates whether LAN gear (managed switches, access points, routers) answers ARP probes whose **sender IP is `0.0.0.0`** — an RFC 5227-style "Address Conflict Detection" probe (`op=1 who-have`, `psrc=0.0.0.0`) — and at what real packets-per-second scapy/Npcap can send them through a given adapter.

## Scope

- CLI for ARP-based host discovery on the local LAN.
- Adapter listing and selection, target IP, burst count/interval, optional ARP-reply sniffing, dry-run mode.
- Windows-first (Npcap + scapy); run as Administrator for raw L2 send/sniff.
- Results reported per adapter: packets sent, errors, elapsed time, send rate (packets/sec), and any ARP replies received.

## Non-goals

- Active vulnerability scanning, exploitation, or credential gathering.
- Linux/macOS support at this time.
- Production service discovery (mDNS, SNMP, LLDP, etc.) — may follow as separate spikes.

## Principles

1. **Spike first.** Validate assumptions in `spikes/` before they shape the build.
2. **Spikes stay throwaway.** A validated spike informs the design; it is not productized in place.
3. **Document the environment.** Every spike states its prerequisites (Npcap, Administrator, Python 3 + scapy) and what could not be verified due to environment limits.
4. **Record the decision.** Each spike ends with a verdict that the build can act on.

## Success criteria

- For each target device: observed whether it answers `psrc=0.0.0.0` ARP probes, confirmed via sniff/Wireshark.
- Real send rate measured in packets/sec per adapter.
- A recorded decision on whether `0.0.0.0`-sender probes are viable for discovery, or whether the design must use a real sender IP or a different probe method.