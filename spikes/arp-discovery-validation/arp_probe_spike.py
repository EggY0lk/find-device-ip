#!/usr/bin/env python3
"""
ARP discovery validation spike (throwaway — NOT production).

Purpose
-------
Check whether LAN devices (managed switch, AP, router) answer an ARP
probe whose *sender IP* is 0.0.0.0 (RFC 5227-style "Address Conflict
Detection" probe: op=1, psrc=0.0.0.0, hwdst=broadcast, pdst=<target>).

What it does
------------
1. Lists network adapters (NPF device name, IPv4, MAC).
2. Lets you pick an adapter.
3. Builds one ARP probe: Ether(dst=ff:ff:ff:ff:ff:ff) /
   ARP(op=1, hwsrc=<adapter MAC>, psrc=0.0.0.0, hwdst=ff:ff:ff:ff:ff:ff,
   pdst=<target IP>)
4. Sends N probes (burst) through scapy sendp() on the chosen adapter and
   measures the *real* send rate (packets/sec, wall-clock timed).
5. Optionally sniffs for ARP replies (op=2) from the target for N seconds
   and reports who answered.

Prerequisites (Windows)
-----------------------
* Python 3
* scapy:  pip install scapy
* Npcap (https://nmap.org/npcap/) — required for scapy to actually put
  frames on the wire (sendp/sniff use libpcap/NPF). Without Npcap this
  script still runs, lists adapters, and can --dry-run the packet, but
  cannot send or sniff on the wire.

Run as Administrator (raw L2 send needs elevation).

Usage
-----
  python arp_probe_spike.py --list
  python arp_probe_spike.py                    # interactive: pick adapter, target IP
  python arp_probe_spike.py --iface 2 --target 192.168.1.1 --count 100
  python arp_probe_spike.py --iface 2 --target 192.168.1.1 --forever --sniff 3
  python arp_probe_spike.py --dry-run --target 192.168.1.1   # no send, no Npcap needed
"""

import argparse
import signal
import sys
import time
from contextlib import suppress

from scapy.all import ARP, Ether, conf, get_if_addr, get_if_hwaddr, get_if_list, sendp, sniff

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
SENDER_IP = "0.0.0.0"  # the probe's sender IP (RFC 5227 style)

_stop = False


def handle_sigint(signum, frame):
    global _stop
    _stop = True


def list_adapters():
    """Return list of dicts: index, device, ip, mac, usable."""
    rows = []
    for idx, dev in enumerate(get_if_list()):
        with suppress(Exception):
            ip = get_if_addr(dev)
        with suppress(Exception):
            mac = get_if_hwaddr(dev)
        rows.append(
            {
                "index": idx,
                "device": dev,
                "ip": ip or "0.0.0.0",
                "mac": mac or "00:00:00:00:00:00",
            }
        )
    return rows


def usable(row):
    """Heuristic: real MAC and a non-loopback, non-zero IPv4."""
    ip, mac = row["ip"], row["mac"]
    return mac not in ("00:00:00:00:00:00", None) and ip not in (
        "0.0.0.0",
        "127.0.0.1",
        None,
    )


def build_probe(iface_mac, target_ip):
    ether = Ether(src=iface_mac, dst=BROADCAST_MAC)
    arp = ARP(op=1, hwsrc=iface_mac, psrc=SENDER_IP, hwdst=BROADCAST_MAC, pdst=target_ip)
    return ether / arp


def fmt_rows(rows):
    lines = []
    for r in rows:
        mark = "*" if usable(r) else " "
        lines.append(
            f" [{mark}] {r['index']:2d}  {r['device']}\n"
            f"        ip={r['ip']:15s}  mac={r['mac']}"
        )
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="ARP 0.0.0.0-sender probe spike.")
    ap.add_argument("--list", action="store_true", help="list adapters and exit")
    ap.add_argument("--iface", type=int, help="adapter index (from --list)")
    ap.add_argument("--target", help="target IP to probe (e.g. 192.168.1.1)")
    ap.add_argument("--count", type=int, default=100, help="probes to send in burst (default 100)")
    ap.add_argument(
        "--interval", type=float, default=0.0, help="seconds between probes (0 = as fast as possible)"
    )
    ap.add_argument(
        "--forever", action="store_true", help="send until Ctrl+C, then report average rate"
    )
    ap.add_argument("--sniff", type=float, default=0.0, help="seconds to sniff for ARP replies after sending")
    ap.add_argument(
        "--dry-run", action="store_true", help="build and print the packet without sending (no Npcap needed)"
    )
    args = ap.parse_args()

    rows = list_adapters()
    if not rows:
        print("No adapters found by scapy.")
        return 1
    print(f"{len(rows)} adapter(s):")
    print(fmt_rows(rows))
    print()

    if args.list:
        return 0

    pcap_ok = bool(getattr(conf, "use_pcap", False))
    print(f"scapy pcap provider available: {pcap_ok}")
    if not pcap_ok and not args.dry_run:
        print(
            "WARNING: no libpcap/Npcap provider detected — sendp/sniff will likely fail.\n"
            "Install Npcap (https://nmap.org/npcap/) and re-run as Administrator, or use --dry-run.\n"
        )

    if args.dry_run:
        if not rows:
            return 0
        # pick first usable adapter for the dry-run demo
        pick = next((r for r in rows if usable(r)), rows[0])
        target = args.target or "192.168.1.1"
        pkt = build_probe(pick["mac"], target)
        print(f"DRY-RUN probe (adapter {pick['index']} {pick['device']}, ip={pick['ip']}, mac={pick['mac']}):")
        print(f"  target IP = {target}")
        pkt.show()
        print("\n(dry-run complete — nothing was sent.)")
        return 0

    # Select adapter
    if args.iface is None:
        try:
            args.iface = int(input("Select adapter index: "))
        except (ValueError, EOFError):
            print("Invalid index.")
            return 1
    if args.iface < 0 or args.iface >= len(rows):
        print("Index out of range.")
        return 1
    pick = rows[args.iface]
    if not usable(pick):
        print(
            f"WARNING: adapter {pick['index']} has no usable MAC/IP "
            f"({pick['ip']} / {pick['mac']}); sending may fail."
        )

    # Select target
    target = args.target or input(f"Target IP to probe [192.168.1.1]: ").strip() or "192.168.1.1"

    pkt = build_probe(pick["mac"], target)
    print(f"\nProbe: Ether(dst={BROADCAST_MAC}) / ARP(op=who-have, hwsrc={pick['mac']}, "
          f"psrc={SENDER_IP}, hwdst={BROADCAST_MAC}, pdst={target})")
    print(f"Adapter: {pick['index']} {pick['device']} (ip={pick['ip']}, mac={pick['mac']})")

    if args.sniff:
        signal.signal(signal.SIGINT, handle_sigint)
        replies = []

        def collect(pkt_):
            if pkt_.haslayer(ARP) and pkt_[ARP].op == 2 and pkt_[ARP].psrc == target:
                replies.append(pkt_[ARP])

        print(f"\nSniffing for ARP replies from {target} for {args.sniff}s (pre-sniff)...")
        try:
            sniff(iface=pick["device"], filter="arp", prn=collect, timeout=args.sniff, store=0)
        except Exception as e:
            print(f"  sniff error: {e} (Npcap required for live capture)")
        print(f"  ARP replies received from {target}: {len(replies)}")
        for r in replies:
            print(f"    {r.psrc} is at {r.hwsrc}")

    # Send
    sent = 0
    errors = 0
    t0 = time.perf_counter()

    def send_one():
        nonlocal sent, errors
        try:
            sendp(pkt, iface=pick["device"], verbose=0)
            sent += 1
        except Exception as e:
            errors += 1
            if errors <= 5:
                print(f"  send error: {e}")

    if args.forever:
        print(f"\nSending probes as fast as possible (interval={args.interval}s). Ctrl+C to stop...\n")
        signal.signal(signal.SIGINT, handle_sigint)
        try:
            while not _stop:
                send_one()
                if args.interval:
                    time.sleep(args.interval)
        except KeyboardInterrupt:
            pass
    else:
        print(f"\nSending {args.count} probe(s) (interval={args.interval}s)...\n")
        for _ in range(args.count):
            send_one()
            if args.interval:
                time.sleep(args.interval)

    t1 = time.perf_counter()
    elapsed = t1 - t0
    rate = sent / elapsed if elapsed > 0 else float("inf")

    print("\n--- result ---")
    print(f"adapter : {pick['index']} {pick['device']}")
    print(f"target  : {target}")
    print(f"sent    : {sent}")
    print(f"errors  : {errors}")
    print(f"elapsed : {elapsed:.4f} s")
    print(f"send rate: {rate:,.1f} packets/sec (scapy sendp loop, wall-clock)")
    if args.sniff:
        print(f"replies : {len(replies)} ARP reply(ies) from {target}")
    print("---------------")
    return 0 if errors == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
