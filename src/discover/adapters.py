"""Network adapter discovery for find-device-ip.

Lists local network adapters (device name, friendly name, IPv4, MAC,
usable flag), filters out loopback / zero-MAC adapters, and resolves a
user-supplied ``--iface`` value (integer index or device name) to the
chosen adapter's MAC address and device name for ARP sending.

Backed by scapy (``get_if_list``, ``get_if_addr``, ``get_if_hwaddr``).
Degrades gracefully when scapy or Npcap is absent: listing returns an
empty list instead of crashing, and selection raises
:class:`AdapterError` with a clear message.

On Windows each adapter also gets a human-readable ``friendly_name``
(e.g. ``Wi-Fi``, ``Ethernet``) by correlating the scapy adapter's IPv4
and MAC with ``netsh interface ip show interfaces`` / ``netsh interface
ip show ipaddress`` and ``getmac /v /fo csv`` output. On Linux/macOS
``friendly_name`` falls back to the scapy device name.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

ZERO_MAC = "00:00:00:00:00:00"
ZERO_IP = "0.0.0.0"
LOOPBACK_PREFIX = "127."

# Interface-state tokens that precede the name in ``netsh interface ip
# show interfaces`` output (English). Localized states leak into the
# parsed name; friendly-name resolution still degrades gracefully.
_NETSH_STATES = {
    "connected",
    "disconnected",
    "connecting",
    "disconnecting",
}


class AdapterError(RuntimeError):
    """Raised when no suitable adapter can be selected."""


@dataclass(frozen=True)
class Adapter:
    """A single network adapter as seen by scapy."""

    index: int
    name: str            # scapy device name (e.g. \Device\NPF\{GUID} on Windows)
    friendly_name: str   # human-readable name (e.g. "Wi-Fi"); equals `name` off Windows
    ipv4: str
    mac: str
    usable: bool         # True when it has a real MAC and a usable IPv4


# Bound lazily so this module imports even when scapy is not installed.
_get_if_addr = None
_get_if_hwaddr = None
_get_if_list = None


def _load_scapy() -> bool:
    """Bind the scapy helpers. Returns True when the import succeeded."""
    global _get_if_addr, _get_if_hwaddr, _get_if_list
    if _get_if_list is not None:
        return True
    try:
        from scapy.all import get_if_addr, get_if_hwaddr, get_if_list
    except Exception:  # scapy not installed, or Npcap/provider missing
        _get_if_addr = _get_if_hwaddr = _get_if_list = None
        return False
    _get_if_addr, _get_if_hwaddr, _get_if_list = get_if_addr, get_if_hwaddr, get_if_list
    return True


def _netsh_interface_names(text: str) -> dict[int, str]:
    """``Idx -> friendly name`` from ``netsh interface ip show interfaces``.

    Columns are Idx, Met, MTU, [State], Name; the name may contain
    spaces, so numeric columns and a known state token are skipped
    before the name is reassembled.
    """
    rows: dict[int, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        try:
            idx = int(parts[0])
        except ValueError:
            continue  # header / separator lines
        pos = 1
        while pos < len(parts) and parts[pos].isdigit():
            pos += 1
        if (
            pos + 1 < len(parts)
            and parts[pos].lower() == "media"
            and parts[pos + 1].lower() == "disconnected"
        ):
            pos += 2
        elif pos < len(parts) and parts[pos].lower() in _NETSH_STATES:
            pos += 1
        name = " ".join(parts[pos:])
        if name:
            rows[idx] = name
    return rows


def _netsh_addresses(text: str) -> list[str]:
    """IPv4 addresses from ``netsh interface ip show ipaddress <name>``."""
    ips: list[str] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == "address":
            try:
                ipaddress.IPv4Address(parts[1])
            except ValueError:
                continue
            ips.append(parts[1])
    return ips


def _parse_getmac_csv(text: str) -> dict[str, str]:
    """``normalized MAC -> friendly name`` from ``getmac /v /fo csv``."""
    mapping: dict[str, str] = {}
    try:
        reader = csv.DictReader(io.StringIO(text))
    except Exception:
        return mapping
    for row in reader:
        mac = (row.get("Physical Address") or "").strip()
        name = (row.get("Connection Name") or "").strip()
        if mac and mac.upper() != "N/A" and name:
            mapping[_normalize_mac(mac)] = name
    return mapping


def _normalize_mac(mac: str) -> str:
    """Normalize a MAC to lowercase colon-separated form."""
    return mac.replace("-", ":").replace(".", ":").lower()


def _run(cmd: list[str]) -> str:
    """Run *cmd* and return its stdout, or ``""`` when it cannot be run."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except Exception:  # command missing, not Windows, timed out, ...
        return ""
    return proc.stdout or ""


def _windows_name_maps() -> tuple[dict[str, str], dict[str, str]]:
    """(ipv4 -> friendly name, mac -> friendly name) via netsh + getmac.

    ``netsh interface ip show interfaces`` lists every interface with its
    friendly name; ``netsh interface ip show ipaddress <name>`` yields
    that interface's IPv4 addresses; ``getmac /v /fo csv`` yields each
    adapter's MAC and friendly name. Failures on any command degrade to
    an empty map for that axis.
    """
    ip_to_name: dict[str, str] = {}
    interfaces = _netsh_interface_names(_run(["netsh", "interface", "ip", "show", "interfaces"]))
    for name in interfaces.values():
        for ip in _netsh_addresses(
            _run(["netsh", "interface", "ip", "show", "ipaddress", name])
        ):
            ip_to_name.setdefault(ip, name)
    mac_to_name = _parse_getmac_csv(_run(["getmac", "/v", "/fo", "csv"]))
    return ip_to_name, mac_to_name


def _resolve_friendly_name(
    device: str,
    ipv4: str,
    mac: str,
    ip_to_name: dict[str, str],
    mac_to_name: dict[str, str],
) -> str:
    """Resolve one scapy device to a friendly name, best effort.

    Match order: real MAC (via getmac), then usable IPv4 (via netsh);
    anything unresolved falls back to the scapy device name. Off Windows
    there is no friendly name, so the device name is returned as-is.
    """
    if sys.platform != "win32":
        return device
    if mac and mac != ZERO_MAC:
        name = mac_to_name.get(_normalize_mac(mac))
        if name:
            return name
    if ipv4 and ipv4 != ZERO_IP and not ipv4.startswith(LOOPBACK_PREFIX):
        name = ip_to_name.get(ipv4)
        if name:
            return name
    return device


def is_usable(ipv4: str, mac: str) -> bool:
    """True when the adapter looks usable for ARP sending.

    An adapter is usable when it has a real (non-zero) MAC and a
    non-loopback, non-zero IPv4 address.
    """
    if not mac or mac == ZERO_MAC:
        return False
    if not ipv4 or ipv4 == ZERO_IP or ipv4.startswith(LOOPBACK_PREFIX):
        return False
    return True


def list_adapters() -> list[Adapter]:
    """Return every adapter scapy can see, annotated with the usable flag.

    Returns an empty list when scapy or Npcap is unavailable rather than
    raising; a single bad adapter never breaks the whole listing.
    """
    if not _load_scapy() or _get_if_list is None:
        return []
    rows: list[Adapter] = []
    try:
        devices = list(_get_if_list() or [])
    except Exception:
        return []
    is_windows = sys.platform == "win32"
    if is_windows:
        ip_to_name, mac_to_name = _windows_name_maps()
    else:
        ip_to_name = mac_to_name = {}
    for idx, dev in enumerate(devices):
        dev = str(dev)
        try:
            ipv4 = _get_if_addr(dev) or ZERO_IP
        except Exception:
            ipv4 = ZERO_IP
        try:
            mac = _get_if_hwaddr(dev) or ZERO_MAC
        except Exception:
            mac = ZERO_MAC
        if is_windows:
            friendly = _resolve_friendly_name(dev, ipv4, mac, ip_to_name, mac_to_name)
        else:
            friendly = dev
        rows.append(
            Adapter(
                index=idx,
                name=dev,
                friendly_name=friendly,
                ipv4=str(ipv4),
                mac=str(mac),
                usable=is_usable(ipv4, mac),
            )
        )
    return rows


def usable_adapters() -> list[Adapter]:
    """Return adapters usable for ARP sending (real MAC, non-loopback IPv4)."""
    return [a for a in list_adapters() if a.usable]


def select_adapter(
    iface: Optional[str | int] = None,
    *,
    adapters: Optional[list[Adapter]] = None,
) -> Adapter:
    """Resolve a user ``--iface`` value to an :class:`Adapter`.

    ``iface`` may be:

    * an integer index into *adapters* (numeric strings are accepted too,
      since ``--iface`` always arrives from the CLI as a string)
    * a device name — exact match first, then case-insensitive substring
    * ``None`` — the first usable adapter

    The pool defaults to the full adapter list (as displayed by ``--list``),
    so integer indexes match what the user sees. The resolved adapter must be
    usable (real MAC, non-loopback IPv4); otherwise :class:`AdapterError` is
    raised because ARP sending needs a real adapter. *adapters* overrides the
    pool for callers and tests.
    """
    pool = list(adapters) if adapters is not None else list_adapters()
    if not pool:
        raise AdapterError(
            "No network adapters found by scapy. Install Npcap and re-run as Administrator."
        )

    if isinstance(iface, str) and iface.isdigit():
        iface = int(iface)

    if iface is None:
        for a in pool:
            if a.usable:
                return a
        raise AdapterError(
            "No usable network adapters found (real MAC and non-loopback IPv4 required)."
        )

    if isinstance(iface, int):
        if 0 <= iface < len(pool):
            chosen = pool[iface]
        else:
            raise AdapterError(f"Adapter index {iface} out of range (0-{len(pool) - 1}).")
    else:
        text = str(iface)
        chosen = None
        for a in pool:  # exact name match first
            if text.lower() in (a.name.lower(), a.friendly_name.lower()):
                chosen = a
                break
        if chosen is None:  # case-insensitive substring match
            for a in pool:
                if text.lower() in a.name.lower():
                    chosen = a
                    break
        if chosen is None:
            raise AdapterError(f"No adapter matching {text!r}.")

    if not chosen.usable:
        raise AdapterError(
            f"Adapter {chosen.index} {chosen.name} is not usable for ARP sending "
            f"(ipv4={chosen.ipv4}, mac={chosen.mac})."
        )
    return chosen


def resolve_for_arp(iface: Optional[str | int] = None) -> tuple[str, str]:
    """Return ``(mac, device_name)`` for the adapter chosen by ``--iface``.

    Intended for ARP sending: pick an adapter, then hand its MAC and
    device name to scapy's ``sendp``/``sniff``.
    """
    chosen = select_adapter(iface)
    return chosen.mac, chosen.name
