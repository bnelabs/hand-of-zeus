"""Synthetic CAN and Ethernet captures serialized independently of HoZ."""

from __future__ import annotations

import struct
import zlib

from firmware_fixtures import DTC_CODES, GRID, RAM, torque

XCP_MASTER, XCP_SLAVE = 0x561, 0x595
CCP_MASTER, CCP_SLAVE, CCP_DAQ = 0x6B1, 0x6B7, 0x6FF


def xcp_commands():
    def address(opcode, count, va):
        return bytes([opcode, count, 0, 0]) + va.to_bytes(4, "little")

    grid_alias = GRID | 0x20000000
    return [
        (b"\xff\0", b"\xff\x05\x00\x08\x08\x00\x01\x01"),
        (address(0xF6, 0, grid_alias + 7 * 4), b"\xff"),
        (b"\xf5\x04", b"\xff" + struct.pack("<f", torque(2, 1))),
        (b"\xf0\x04" + struct.pack("<f", 37.75), b"\xff"),
        (b"\xf0\x04" + struct.pack("<f", 99.0), b"\xfe\x25"),
        (b"\xf5\x04", b"\xff" + struct.pack("<f", torque(4, 1))),
        (address(0xF4, 4, grid_alias), b"\xff" + struct.pack("<f", 13.5)),
        (b"\xf6\0", b"\xfe\x21"),
        (b"\xd5\x00\x01\x00", b"\xff"),
        (b"\xd4\0\0\0\x01", b"\xff"),
        (b"\xd3\0\0\0\0\x02", b"\xff"),
        (b"\xe2\0\0\0\0\0", b"\xff"),
        (b"\xe1\xff\x04\0" + grid_alias.to_bytes(4, "little"), b"\xff"),
        (b"\xe1\xff\x02\0" + RAM.to_bytes(4, "little"), b"\xff"),
        (b"\xde\x02\0\0", b"\xff\x25"),
        (b"\xdd\x01", b"\xff"),
    ]


def ccp_commands():
    def address(va):
        return va.to_bytes(4, "big")

    return [
        (0x01, b"\x33\0", b""),
        (0x02, b"\x01\x00" + address(RAM), b""),
        (0x02, b"\x00\x00" + address(GRID), b""),
        (0x04, b"\x04", struct.pack("<f", 18.0)),
        (0x03, b"\x04" + struct.pack("<f", 20.5), b"\0" + address(GRID + 8)),
        (0x0F, b"\x02\0" + address(RAM), struct.pack("<h", -40)),
        (0x14, b"\0\0" + address(CCP_DAQ), b"\x01\x09"),
        (0x15, b"\0\0\0", b""),
        (0x16, b"\x04\0" + address(GRID), b""),
        (0x06, b"\x01\0\0\x01\x00\x01", b""),
    ]


def can_asc(frames):
    records = ["base hex timestamps absolute"]
    for i, (can_id, data) in enumerate(frames):
        records.append(f"{i / 1000:.6f} 1 {can_id:X} Rx d {len(data)} {data.hex(' ').upper()}")
    return "\n".join(records) + "\n"


def can_blf(frames):
    objects = []
    for i, (can_id, data) in enumerate(frames):
        body = struct.pack("<HBBI", 1, 0, len(data), can_id) + data.ljust(8, b"\0")
        objects.append(struct.pack("<4sHHIIQQ", b"LOBJ", 32, 2, 32 + len(body), 1, 0, i * 1_000_000) + body)
    raw = b"".join(objects)
    container = struct.pack("<HHIQ", 2, 0, len(raw), 0) + zlib.compress(raw)
    logg = (b"LOGG" + struct.pack("<I", 144)).ljust(144, b"\0")
    return logg + struct.pack("<4sHHII", b"LOBJ", 16, 1, 16 + len(container), 10) + container


def can_captures(directory):
    xcp = [pair for req, res in xcp_commands() for pair in [(XCP_MASTER, req), (XCP_SLAVE, res)]]
    xcp.extend([
        (XCP_SLAVE, b"\x25" + struct.pack("<fh", 32.25, -38)),
        (XCP_SLAVE, b"\x25\xff\x00"),
        (0x4B1, b"\xff\x05\x00\x08\x08\x00\x01\x01"),  # no master on this link
    ])
    ccp = []
    for ctr, (command, data, response) in enumerate(ccp_commands(), 1):
        ccp.append((CCP_MASTER, (bytes([command, ctr]) + data).ljust(8, b"\xff")))
        if command == 4:
            ccp.append((CCP_SLAVE, bytes([0xFF, 0, 0xEF]).ljust(8, b"\xff")))
        ccp.append((CCP_SLAVE, (bytes([0xFF, 0, ctr]) + response).ljust(8, b"\xff")))
    ccp.append((CCP_DAQ, b"\x09" + struct.pack("<f", 27.5) + b"\xff" * 3))
    uds = [
        (0x701, b"\x03\x19\x02\xff"),
        (0x709, b"\x07\x59\x02\xff" + DTC_CODES[0].to_bytes(3, "big") + b"\x2f"),
    ]
    asc, blf = directory / "bench.asc", directory / "bench.blf"
    asc.write_text(can_asc(xcp + ccp + uds))
    blf.write_bytes(can_blf(xcp + ccp + uds))
    return asc, blf


def htons(value):
    return value.to_bytes(2, "big")


def ethernet_frame(data, master, tcp=False, sequence=0, flags=0x18):
    source_port, dest_port = (51921, 5555) if master else (5555, 51921)
    if tcp:
        body = struct.pack(">HHIIBBHHH", source_port, dest_port, sequence, 0, 0x50, flags, 8192, 0, 0) + data
    else:
        body = struct.pack(">HHHH", source_port, dest_port, 8 + len(data), 0) + data
    source, dest = (0xC0000201, 0xC0000202) if master else (0xC0000202, 0xC0000201)
    ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(body), 1, 0, 64, 6 if tcp else 17, 0, source, dest)
    return b"\0" * 12 + htons(0x0800) + ip + body


def pcapng(packets):
    def block(kind, body):
        size = 12 + len(body)
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    intf = block(1, struct.pack("<HHI", 1, 0, 65535))
    epb = []
    for i, pkt in enumerate(packets, 1):
        body = struct.pack("<IIIII", 0, 0, i * 1000, len(pkt), len(pkt))
        epb.append(block(6, body + pkt + b"\0" * ((-len(pkt)) & 3)))
    return shb + intf + b"".join(epb)


def pcap(packets):
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return header + b"".join(struct.pack("<IIII", 7, i * 1000, len(pkt), len(pkt)) + pkt
                             for i, pkt in enumerate(packets, 1))


def xcp_packet(ctr, data):
    return struct.pack("<HH", len(data), ctr) + data


def ethernet_captures(directory):
    # Motorola CTO addresses with little-endian measurement values from A2L.
    # The final three reads exercise address-granularity alignment.
    command_pairs = [(b"\xff\0", b"\xff\x05\x01\x20\x00\x20\x01\x01")]
    test_data = [
        (RAM, struct.pack("<h", -40)),
        (RAM + 2, struct.pack("<H", 11)),
        (RAM + 4, struct.pack("<f", 1.5)),
        (RAM + 8, struct.pack("<H", 9)),
        (RAM + 10, struct.pack("<H", 2)),
        (RAM + 12, struct.pack("<H", 7)),
        (RAM + 14, struct.pack("<H", 4)),
    ]
    for address, data in test_data:
        command_pairs.append((bytes([0xF4, len(data), 0, 0]) + address.to_bytes(4, "big"), b"\xff" + data))
    command_pairs.append((b"\xed\x04\0\0" + GRID.to_bytes(4, "big") + struct.pack("<f", 20.75), b"\xff"))
    command_pairs.append((b"\xf5\x04", b"\xff" + struct.pack("<f", 25.0)))
    udp = []
    for ctr, (req, res) in enumerate(command_pairs, 1):
        udp.extend([ethernet_frame(xcp_packet(ctr, req), True),
                    ethernet_frame(xcp_packet(ctr + 200, res), False)])
    # A mismatching UDP length must not produce a new CTO or move the MTA.
    udp.append(ethernet_frame(b"\xff\xff\x91\x00\xff\0", True))

    tcp = [ethernet_frame(b"", True, True, 1000, 2), ethernet_frame(b"", False, True, 6000, 0x12)]
    master_seq, slave_seq = 1001, 6001
    choices = [(b"\xff\0", b"\xff\x05\x03\x20\x00\x20\x01\x01")]
    wire = GRID // 2
    choices.extend([
        (b"\xf6\0\0\0" + wire.to_bytes(4, "big"), b"\xff"),
        (b"\xf5\x02", b"\xff\0" + struct.pack("<f", 17.0)),
        (b"\xf5\x02", b"\xff\0" + struct.pack("<f", 21.0)),
        (b"\xf5\x02", b"\xff\0\x01"),
    ])
    for ctr, (req, res) in enumerate(choices):
        message = xcp_packet(ctr, req)
        boundary = min(2 + ctr, len(message) - 1)
        # TCP sequence numbers independently determine the header and packet boundaries.
        tcp.append(ethernet_frame(message[boundary:], True, True, master_seq + boundary))
        tcp.append(ethernet_frame(message[:boundary], True, True, master_seq))
        tcp.append(ethernet_frame(message[:boundary], True, True, master_seq))  # retransmission
        master_seq += len(message)
        message = xcp_packet(50 + ctr, res)
        tcp.append(ethernet_frame(message, False, True, slave_seq))
        slave_seq += len(message)

    udp_path, tcp_path = directory / "udp.pcapng", directory / "tcp.pcap"
    udp_path.write_bytes(pcapng(udp))
    tcp_path.write_bytes(pcap(tcp))
    return udp_path, tcp_path
