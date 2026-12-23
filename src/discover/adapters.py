"""Network adapter discovery for network-discovery-cli.

Lists local network adapters (device name, IPv4, MAC, usable flag),
filters out loopback / zero-MAC adapters, and resolves a user-supplied
``--iface`` value (integer index or device name) to the chosen adapter's
MAC address and device name for ARP sending.

Backed by scapy (``get_if_list``, ``get_if_addr``, ``get_if_hwaddr``).
Degrades gracefully when scapy or Npcap is absent: listing returns an
empty list instead of crashing, and selection raises
:class:`AdapterError` with a clear message.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

ZERO_MAC = "00:00:00:00:00:00"
ZERO_IP = "0.0.0.0"
LOOPBACK_PREFIX = "127."


class AdapterError(RuntimeError):
    """Raised when no suitable adapter can be selected."""


@dataclass(frozen=True)
class Adapter:
    """A single network adapter as seen by scapy."""

    index: int
    name: str            # scapy device name (e.g. NPF\\{GUID} on Windows)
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
    for idx, dev in enumerate(devices):
        try:
            ipv4 = _get_if_addr(dev) or ZERO_IP
        except Exception:
            ipv4 = ZERO_IP
        try:
            mac = _get_if_hwaddr(dev) or ZERO_MAC
        except Exception:
            mac = ZERO_MAC
        rows.append(
            Adapter(
                index=idx,
                name=str(dev),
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
            if a.name == text:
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
