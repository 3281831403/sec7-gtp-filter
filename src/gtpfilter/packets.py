"""GTP-U header decoding and a first match traffic filter.

A GPRS Tunnelling Protocol user plane packet starts with a one byte flags
field (version, protocol type, extension header, sequence and N-PDU bits),
the message type, the length of everything after the first eight bytes, the
TEID and, when the S or PN bit is set, a four byte sequence/N-PDU block.
Extension headers form a chain that ends at next-header value zero.
"""

from __future__ import annotations

from dataclasses import dataclass, field

VERSION = 1
PT_BIT = 0x10
E_BIT = 0x04
S_BIT = 0x02
PN_BIT = 0x01
BASE_HEADER = 8
OPTIONAL_BLOCK = 4


class GtpError(ValueError):
    """Raised when a GTP-U packet cannot be decoded."""


class FilterError(ValueError):
    """Raised when a filter document is invalid."""


@dataclass(frozen=True)
class Gtpu:
    flags: int
    message_type: int
    length: int
    teid: int
    sequence: int
    npdu: int
    extensions: tuple
    payload: bytes


@dataclass(frozen=True)
class Decision:
    action: str
    teid: int
    message_type: int
    sequence: int
    reason: str = ""


@dataclass(frozen=True)
class Filter:
    teid_ranges: tuple = ()
    types: tuple = ()
    max_payload: int | None = None
    required_extension: int | None = None


@dataclass
class Counters:
    allowed: int = 0
    denied: int = 0
    dropped: int = 0


def _as_bytes(data):
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise GtpError("packet must be bytes")


def _parse_number(text):
    try:
        return int(text, 0)
    except ValueError:
        raise FilterError("bad number: %s" % text)


def _parse_extension_chain(raw, offset):
    """Walk a self-describing GTP-U extension header chain.

    Each extension header starts at ``offset`` with a one-byte length given
    in four-byte units, a one-byte content type and a two-byte big-endian
    next extension type.  The chain ends at a next-type value of zero.  It
    returns ``(extensions, offset_after_chain)``; every malformed header
    raises ``GtpError`` so the capture loop counts the frame as dropped.
    """
    extensions = []
    while True:
        if offset + 4 > len(raw):
            raise GtpError("extension header is truncated")
        unit_count = raw[offset]
        if unit_count < 1:
            raise GtpError("extension header length must be positive")
        total = unit_count * 4
        if offset + total > len(raw):
            raise GtpError("extension header is truncated")
        content_type = raw[offset + 1]
        next_type = int.from_bytes(raw[offset + 2:offset + 4], "big")
        extensions.append((content_type, raw[offset + 4:offset + total]))
        offset += total
        if next_type == 0:
            return tuple(extensions), offset


def parse_gtpu(data):
    """Decode one GTP-U packet and its extension header chain.

    Wire contract implemented here: the base header is eight bytes (flags,
    message type, big-endian length of everything after the base header,
    big-endian TEID) and the length field must equal ``len(packet) - 8``;
    the version is the top three bits of the flags byte and must be 1 and
    the protocol type bit (0x10) must be set.  The four byte sequence/N-PDU
    block exists only when the S bit (0x02) or the PN bit (0x01) is set:
    the sequence number is the big-endian two bytes at offset 8 and the
    N-PDU number is the byte at offset 10.  When the E bit (0x04) is set,
    the extension chain begins at the current offset -- right after the
    base header when neither S nor PN is set, otherwise after the optional
    block -- and is walked by _parse_extension_chain until next type zero.
    """
    raw = _as_bytes(data)
    if len(raw) < BASE_HEADER:
        raise GtpError("packet shorter than the base header")
    flags = raw[0]
    version = (flags >> 5) & 0x07
    if version != VERSION:
        raise GtpError("unsupported GTP version")
    if not flags & PT_BIT:
        raise GtpError("protocol type bit is not set")
    length = int.from_bytes(raw[2:4], "big")
    if length != len(raw) - BASE_HEADER:
        raise GtpError("length field does not match the packet")
    message_type = raw[1]
    teid = int.from_bytes(raw[4:8], "big")
    sequence = 0
    npdu = 0
    offset = BASE_HEADER
    # The optional block is present exactly when S or PN is set.
    if flags & (S_BIT | PN_BIT):
        if len(raw) < BASE_HEADER + OPTIONAL_BLOCK:
            raise GtpError("optional block is truncated")
        sequence = int.from_bytes(raw[8:10], "big")
        npdu = raw[10]
        offset = BASE_HEADER + OPTIONAL_BLOCK
    extensions = ()
    if flags & E_BIT:
        extensions, offset = _parse_extension_chain(raw, offset)
    return Gtpu(
        flags=flags,
        message_type=message_type,
        length=length,
        teid=teid,
        sequence=sequence,
        npdu=npdu,
        extensions=extensions,
        payload=raw[offset:],
    )


def parse_filter(text):
    """Parse the allow rules of the filter."""
    if not isinstance(text, str):
        raise FilterError("filter must be text")
    teid_ranges = []
    types = []
    max_payload = None
    required_extension = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0] == "allow" and len(parts) == 3 and parts[1] == "teid":
            low, sep, high = parts[2].partition("-")
            if not sep:
                raise FilterError("teid range must be low-high")
            low = _parse_number(low)
            high = _parse_number(high)
            if not 0 <= low <= high <= 0xFFFFFFFF:
                raise FilterError("teid range out of bounds")
            teid_ranges.append((low, high))
            continue
        if parts[0] == "allow" and len(parts) == 3 and parts[1] == "type":
            types.append(_parse_number(parts[2]))
            continue
        if parts[0] == "max_payload" and len(parts) == 2:
            max_payload = int(parts[1])
            if max_payload < 1:
                raise FilterError("max_payload must be positive")
            continue
        if parts[0] == "require_extension" and len(parts) == 2:
            required_extension = _parse_number(parts[1])
            continue
        raise FilterError("unknown filter line: %s" % line)
    return Filter(
        teid_ranges=tuple(teid_ranges),
        types=tuple(types),
        max_payload=max_payload,
        required_extension=required_extension,
    )


def apply_filter(packet, rules):
    """Decide whether a decoded packet may pass the filter.

    The filter is default deny.  The decision order is fixed: first the
    TEID/type match (a TEID inside any configured closed range or a listed
    message type), then the required extension check, then the payload
    limit (rejected only when the payload is strictly longer than the
    configured maximum).
    """
    if not isinstance(packet, Gtpu):
        raise FilterError("apply_filter needs a decoded packet")
    if not isinstance(rules, Filter):
        raise FilterError("apply_filter needs a filter")
    matched = any(low <= packet.teid <= high for low, high in rules.teid_ranges)
    if not matched:
        matched = packet.message_type in rules.types
    if not matched:
        return Decision(
            action="deny",
            teid=packet.teid,
            message_type=packet.message_type,
            sequence=packet.sequence,
            reason="no allow rule matched",
        )
    if rules.required_extension is not None:
        present = any(
            content_type == rules.required_extension
            for content_type, _ in packet.extensions
        )
        if not present:
            return Decision(
                action="deny",
                teid=packet.teid,
                message_type=packet.message_type,
                sequence=packet.sequence,
                reason="required extension is missing",
            )
    if rules.max_payload is not None and len(packet.payload) > rules.max_payload:
        return Decision(
            action="deny",
            teid=packet.teid,
            message_type=packet.message_type,
            sequence=packet.sequence,
            reason="payload above the limit",
        )
    return Decision(
        action="allow",
        teid=packet.teid,
        message_type=packet.message_type,
        sequence=packet.sequence,
        reason="allowed",
    )


def run_capture(frames, rules):
    """Decode and filter a list of raw packets, keeping counters."""
    decisions = []
    counters = Counters()
    for frame in frames:
        try:
            packet = parse_gtpu(frame)
        except GtpError:
            counters.dropped += 1
            continue
        decision = apply_filter(packet, rules)
        if decision.action == "allow":
            counters.allowed += 1
        else:
            counters.denied += 1
        decisions.append(decision)
    return decisions, counters


def format_decision(decisions):
    """Render decisions as one stable line each."""
    return "\n".join(
        "%s teid=0x%08x type=0x%02x seq=%d %s"
        % (item.action, item.teid, item.message_type, item.sequence, item.reason)
        for item in decisions
    )