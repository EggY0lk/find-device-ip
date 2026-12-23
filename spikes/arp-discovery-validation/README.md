# Spike: ARP 0.0.0.0-sender discovery validation

**Status:** throwaway spike — validate, then discard. Not production code.

## Question
Do LAN devices (managed switch, AP, router) answer an ARP probe whose sender IP is `0.0.0.0`? And at what real packets/sec can scapy/Npcap send them on a given adapter?

## Approach
Single script `arp_probe_spike.py`:
1. Lists adapters (`get_if_list`): NPF device name, IPv4, MAC, usability flag.
2. User picks an adapter and a target IP.
3. Builds `Ether(src=<adapter MAC>, dst=ff:ff:ff:ff:ff:ff) / ARP(op=1 who-has, hwsrc=<adapter MAC>, psrc=0.0.0.0, hwdst=ff:ff:ff:ff:ff:ff, pdst=<target>)`.
4. Sends N probes (burst, wall-clock timed) via `sendp()` → real packets/sec. `--forever` mode sends until Ctrl+C then reports average rate.
5. Optional `--sniff N` captures ARP replies (`op=2`) from the target and reports who answered.
6. `--dry-run` builds and prints the packet without sending (no Npcap needed).
7. Detects missing libpcap/Npcap and warns; live send/sniff require Npcap + Administrator.

## What I verified (this host)
- Python 3.12 + scapy 2.8.0 installed; `import scapy` OK.
- `--list` works: 48 NPF adapters enumerated with IP/MAC.
- `--dry-run --target 192.168.1.1` builds the probe correctly:
  `op=who-has, hwsrc=<adapter MAC>, psrc=0.0.0.0, hwdst=ff:ff:ff:ff:ff:ff, pdst=192.168.1.1`.
- `conf.use_pcap` is `False` — **Npcap is NOT installed on this host**, so `sendp`/`sniff` cannot actually put frames on the wire here. Live send/sniff were therefore not executed (environment limitation, not a script bug).

## What remains / unknowns
- Real wire send rate (`packets/sec`) — needs Npcap installed + Administrator, then run against a real device.
- Whether the target switch/AP/router answers `psrc=0.0.0.0` probes — must be tested on the target network with Wireshark/sniff confirming replies (or lack thereof).
- Some devices drop or ignore ARP requests with `0.0.0.0` sender; that's the thing being validated.

## How to run against test devices
1. Install Npcap (https://nmap.org/npcap/) with "Support raw 802.11..." and WinPcap API compatibility options, then reboot.
2. Install scapy: `py -3.12 -m pip install scapy` (or your python).
3. Run as Administrator:
   ```
   py -3.12 arp_probe_spike.py --list
   # pick the adapter facing the test device, note its index
   py -3.12 arp_probe_spike.py --iface <N> --target <device-ip> --count 100 --sniff 3
   ```
4. Repeat per device (managed switch, AP, router), each with its own IP.
5. Observe: `send rate` (packets/sec) and `replies` count. A reply means the device answered the `0.0.0.0` probe; zero replies means it ignored/dropped it.
6. Cross-check with Wireshark capture on the same adapter to confirm the frame left the wire and whether a reply came back.

## Verdict: PARTIAL
- **Worked:** adapter listing, probe construction with `psrc=0.0.0.0`, burst send-rate timing, dry-run mode.
- **Not validated on wire:** Npcap absent on this host, so `sendp`/`sniff` never transmitted. Script handles the missing-pcap case with a clear warning instead of failing silently.

## Recommendation for the real build
Install Npcap on the test machine, run the burst against each device, and record packets/sec + reply presence per device. If devices consistently ignore `0.0.0.0` probes, the discovery design must use a real sender IP or a different probe method.
