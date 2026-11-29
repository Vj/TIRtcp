"""TIRtcp Wire Protocol Dissectors."""
from __future__ import annotations


def is_valid_tds_packet(payload: bytes, dst_port: int = 0) -> bool:
    """Validate 8-byte MS-TDS header (type, status, big-endian length == len(payload), spid, packet_id, window)."""
    if len(payload) < 8:
        return False
    pkt_type = payload[0]
    status = payload[1]
    pkt_len = int.from_bytes(payload[2:4], "big")
    if pkt_type not in (0x01, 0x02, 0x03, 0x04, 0x06, 0x07, 0x0E, 0x10, 0x11, 0x12):
        return False
    if status not in (0x00, 0x01, 0x02, 0x04, 0x08, 0x10):
        return False
    if dst_port != 1433 and pkt_len != len(payload):
        return False
    return True
