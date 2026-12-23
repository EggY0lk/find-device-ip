<div style="background:#1a1b26;border:1px solid #3b4261;border-radius:8px;padding:16px 20px;color:#c0caf5;font-family:system-ui,-apple-system,Segoe UI,sans-serif;">
  <h1 style="margin:0 0 8px;color:#7aa2f7;font-size:28px;">🌃 network-discovery-cli</h1>
  <p style="margin:0;color:#a9b1d6;">Validate LAN device discovery via ARP probes — spike-grade.</p>
</div>

**Tokyo Night-styled.** Palette: bg `#1a1b26`, surface `#24283b`, fg `#c0caf5`, muted `#a9b1d6`, blue `#7aa2f7`, purple `#bb9af7`, green `#9ece6a`, yellow `#e0af68`, red `#f7768e`.

> ⚠️ **Spike-grade software.** Everything under `spikes/` is throwaway validation: run it, confirm or refute the assumption, then discard or rewrite. Not production code; not shipped as such.

## What this validates

The first spike (`spikes/arp-discovery-validation/`) answers:

- Do managed switches / APs / routers answer an ARP `who-have` whose **sender IP is `0.0.0.0`** (RFC 5227-style Address Conflict Detection probe)?
- At what real packets/sec can scapy/Npcap burst probes through a chosen adapter?
- Which adapters on this host are usable (real MAC + non-loopback IPv4)?

## Spike: arp-probe

```
spikes/arp-discovery-validation/
├── arp_probe_spike.py   # adapter listing → probe build → burst send → optional sniff → rate report
└── README.md            # spike write-up: question, approach, verified, unknowns, verdict
```

The probe:

```
Ether(dst=ff:ff:ff:ff:ff:ff) /
ARP(op=1, hwsrc=<adapter MAC>, psrc=0.0.0.0, hwdst=ff:ff:ff:ff:ff:ff, pdst=<target>)
```

## Requirements

- Windows — **Npcap** required for live send/sniff (WinPcap API compatibility mode); without it only `--dry-run` works
- Python 3 + `scapy`
- **Administrator** — raw L2 send needs elevation

## Usage

```powershell
# list adapters
py -3.12 spikes\arp-discovery-validation\arp_probe_spike.py --list

# burst 100 probes at 192.168.1.1, sniff ARP replies for 3s
py -3.12 spikes\arp-discovery-validation\arp_probe_spike.py --iface 2 --target 192.168.1.1 --count 100 --sniff 3

# dry-run: build and print the probe, no Npcap or elevation needed
py -3.12 spikes\arp-discovery-validation\arp_probe_spike.py --dry-run --target 192.168.1.1
```

## Statement of intent

See [`docs/intent/network-discovery-cli.md`](docs/intent/network-discovery-cli.md).

## License

Not yet licensed — spike-grade repository.