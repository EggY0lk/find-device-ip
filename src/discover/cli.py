"""Command line entry point for find-device-ip.

Wires up the argparse flags, adapter selection via
:mod:`discover.adapters` (``resolve_for_arp`` for MAC + device selection),
the scan engine (:func:`discover.scanner.scan`), and result printing.

Exit codes:

* 0 -- ``--list`` listed adapters, or the scan found at least one device
  (hits printed).
* 1 -- the scan found nothing (the scanned report -- adapters + ranges --
  is printed) or an adapter/error failure occurred.
* 2 -- argument error (raised by argparse itself).

Public API: :func:`build_parser`, :func:`main`.
"""

from __future__ import annotations

import argparse
import os
import sys
from ipaddress import IPv4Address

try:
    from .adapters import AdapterError, list_adapters, resolve_for_arp
    from . import scanner
except ImportError:  # allow direct execution: python src/discover/cli.py
    # `discover` lives under src/, so insert src/ (2 dirnames up from
    # src/discover/cli.py) rather than the repo root (3 dirnames up).
    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    from discover.adapters import AdapterError, list_adapters, resolve_for_arp
    import discover.scanner as scanner


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    ap = argparse.ArgumentParser(
        prog="find-device-ip",
        description="Network discovery CLI: ARP-probe hosts on a LAN and report hits.",
    )
    ap.add_argument(
        "--list",
        action="store_true",
        help="list network adapters and exit",
    )
    ap.add_argument(
        "--iface",
        help="adapter to use: index (from --list), friendly name or device name "
        "(case-insensitive). Required unless --list is given.",
    )
    ap.add_argument(
        "--target-ips",
        help="comma-separated IPs to probe; replaces the default targets",
    )
    ap.add_argument(
        "--full-range",
        action="store_true",
        help="opt-in: also scan 192.168/16 after the defaults",
    )
    ap.add_argument(
        "--all",
        action="store_true",
        dest="all_hits",
        help="don't stop on the first hit; report every device found",
    )
    ap.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="total scan time in seconds (default: 30)",
    )
    ap.add_argument(
        "--quiet",
        action="store_true",
        help="suppress progress; print only results",
    )
    return ap


def _format_hit(hit: dict) -> str:
    """Format one flat hit as 'IP MAC source stage'."""
    return f"{hit['ip']} {hit['mac']} {hit['source']} {hit['stage']}"


def _print_hits(hits: list[dict], all_hits: bool) -> None:
    """Print scan hits; grouped by MAC when ``all_hits`` is set."""
    if all_hits:
        for group in hits:
            print(group["mac"])
            for entry in group["ips"]:
                print(f"    {entry['ip']} {entry['source']} {entry['stage']}")
    else:
        for hit in hits:
            print(_format_hit(hit))


def _print_not_found_report(mac: str | None, device: str, scanned: dict) -> None:
    """Print the scanned report (adapters + ranges) for a not_found scan."""
    print("No devices found.")
    if mac is not None:
        print(f"Adapter: {device} mac={mac}")
    elif scanned.get("adapters"):
        print(f"Adapter: {scanned['adapters'][0]}")
    for rng in scanned.get("ranges", []):
        print(f"Range: {rng['name']}: {rng['count']} targets")


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    rows = list_adapters()

    if args.list:
        if not rows:
            print("No adapters found by scapy (is Npcap installed?).")
            return 1
        for r in rows:
            mark = "*" if r.usable else " "
            print(
                f" [{mark}] {r.index:2d} | {r.friendly_name} | {r.name} | "
                f"{r.ipv4:<15s} | {r.mac} | {r.usable}"
            )
        print()
        return 0

    if args.iface is None:
        ap.error("--iface is required unless --list is given")

    target_ips: list[str] | None = None
    if args.target_ips:
        target_ips = [t.strip() for t in args.target_ips.split(",") if t.strip()]
        for target in target_ips:
            try:
                IPv4Address(target)
            except ValueError:
                ap.error(f"invalid IPv4 address: {target}")
    if not args.timeout > 0:
        ap.error("--timeout must be greater than 0")

    try:
        mac, device = resolve_for_arp(args.iface)
    except AdapterError as exc:
        print(f"Error: {exc}")
        return 1

    chosen = next((r for r in rows if r.name == device), None)
    if not args.quiet:
        if chosen is not None:
            print(
                f"Selected: index={chosen.index} name={device} "
                f"ipv4={chosen.ipv4} mac={mac}"
            )
        else:
            print(f"Selected: name={device} mac={mac}")

    try:
        result = scanner.scan(
            iface=device,
            target_ips=target_ips,
            full_range=args.full_range,
            all_hits=args.all_hits,
            timeout_s=args.timeout,
        )
    except Exception as exc:
        print(f"Error: scan failed: {exc} (is Npcap installed? run as Administrator)")
        return 1

    status = result["status"]
    hits = result["hits"]
    scanned = result.get("scanned", {})

    if status == "found" and hits:
        _print_hits(hits, args.all_hits)
        return 0

    _print_not_found_report(mac, device, scanned)
    return 1


if __name__ == "__main__":
    sys.exit(main())
