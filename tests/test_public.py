"""Public contract tests for GTP-U decoding and filtering."""

from __future__ import annotations

from gtpfilter import apply_filter, parse_filter, parse_gtpu, run_capture


def build(message_type=0xFF, teid=1, payload=b"", sequence=None, npdu=0, extensions=()):
    flags = 0x30
    optional = sequence is not None or bool(extensions)
    if sequence is not None:
        flags |= 0x02
    if npdu:
        flags |= 0x01
    if extensions:
        flags |= 0x04
    body = b""
    if optional:
        first = extensions[0][0] if extensions else 0
        body += (0 if sequence is None else sequence).to_bytes(2, "big")
        body += bytes([npdu, first])
    for index, (content_type, content) in enumerate(extensions):
        next_type = extensions[index + 1][0] if index + 1 < len(extensions) else 0
        total = 4 + len(content)
        units = (total + 3) // 4
        body += bytes([units, content_type]) + next_type.to_bytes(2, "big")
        body += content + b"\x00" * (units * 4 - total)
    packet = (
        bytes([flags, message_type])
        + b"\x00\x00"
        + teid.to_bytes(4, "big")
        + body
        + payload
    )
    length = len(packet) - 8
    return packet[:2] + length.to_bytes(2, "big") + packet[4:]


RULES = parse_filter(
    """
allow teid 0x10-0x20
allow type 0xff
max_payload 64
"""
)


def test_base_header_fields_are_decoded() -> None:
    packet = parse_gtpu(build(teid=0x01020304, payload=b"hello"))
    assert (packet.message_type, packet.teid) == (0xFF, 0x01020304)
    assert packet.payload == b"hello"
    assert packet.extensions == ()


def test_sequence_block_is_required_when_the_s_bit_is_set() -> None:
    packet = parse_gtpu(build(teid=5, sequence=7, npdu=3, payload=b"x"))
    assert (packet.sequence, packet.npdu) == (7, 3)
    assert packet.payload == b"x"


def test_extension_chain_is_walked() -> None:
    packet = parse_gtpu(
        build(teid=9, sequence=1, payload=b"z", extensions=[(0x85, b"abcd"), (0x86, b"efgh")])
    )
    assert packet.extensions == ((0x85, b"abcd"), (0x86, b"efgh"))
    assert packet.payload == b"z"


def test_teid_range_includes_both_bounds() -> None:
    for teid in (0x10, 0x18, 0x20):
        decision = apply_filter(parse_gtpu(build(teid=teid)), RULES)
        assert decision.action == "allow"


def test_packets_without_a_matching_rule_are_denied() -> None:
    decision = apply_filter(parse_gtpu(build(teid=0x99, message_type=0x01)), RULES)
    assert decision.action == "deny"
    assert decision.reason == "no allow rule matched"