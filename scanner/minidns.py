"""Minimal raw-socket DNS resolver (TXT, MX, CAA, A) — no third-party dependency."""
import random
import socket
import struct

RESOLVERS = [
    ("1.1.1.1", 53), ("8.8.8.8", 53), ("9.9.9.9", 53),
]
TIMEOUT = 4


def _encode_name(name):
    out = b""
    for part in name.split("."):
        if part:
            out += bytes([len(part)]) + part.encode("ascii", "ignore")
    return out + b"\x00"


def _parse_name(data, offset):
    labels, jumps = [], 0
    while True:
        if jumps > 32:
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            pointer = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            labels.append(_parse_name(data, pointer)[0])
            offset += 2
            break
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
        jumps += 1
    return ".".join(x for x in labels if x), offset


def _query(name, rtype):
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack("!HH", rtype, 1)
    packet = header + question
    for resolver in RESOLVERS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(TIMEOUT)
                sock.sendto(packet, resolver)
                data, _ = sock.recvfrom(4096)
            flags = struct.unpack("!H", data[2:4])[0]
            if flags & 0x000F:  # non-zero rcode
                return []
            _, offset = _parse_name(data, 12)
            offset += 4  # qtype + qclass
            ancount = struct.unpack("!H", data[6:8])[0]
            answers = []
            for _ in range(ancount):
                _, offset = _parse_name(data, offset)
                atype = struct.unpack("!H", data[offset:offset + 2])[0]
                # RR layout: type(2) class(2) ttl(4) rdlength(2) rdata(...)
                rdlen = struct.unpack("!H", data[offset + 8:offset + 10])[0]
                offset += 10
                rdata = data[offset:offset + rdlen]
                offset += rdlen
                if atype == rtype:
                    answers.append((atype, rdata, data))
            return answers
        except (socket.timeout, OSError, struct.error, IndexError):
            continue
    return []


def a_records(name):
    """Return a list of IPv4 address strings."""
    out = []
    for _t, rdata, _msg in _query(name, 1):
        if len(rdata) == 4:
            out.append(socket.inet_ntoa(rdata))
    return out


def cname_records(name):
    """Return a list of CNAME target hostnames (compression pointers resolved)."""
    out = []
    for _t, rdata, msg in _query(name, 5):
        try:
            pos, labels, jumps = 0, [], 0
            while True:
                if jumps > 32 or pos >= len(rdata):
                    break
                length = rdata[pos]
                if length == 0:
                    break
                if length & 0xC0 == 0xC0:
                    pointer = ((rdata[pos] << 8) | rdata[pos + 1]) & 0x3FFF
                    labels.append(_parse_name(msg, pointer)[0])
                    break
                pos += 1
                labels.append(rdata[pos:pos + length].decode("ascii", "replace"))
                pos += length
                jumps += 1
            target = ".".join(x for x in labels if x)
            if target:
                out.append(target)
        except Exception:
            continue
    return out


def txt_records(name):
    """Return a list of TXT strings."""
    out = []
    for _, rdata, _msg in _query(name, 16):
        try:
            pos, chunks = 0, []
            while pos < len(rdata):
                ln = rdata[pos]
                chunks.append(rdata[pos + 1:pos + 1 + ln].decode("ascii", "replace"))
                pos += 1 + ln
            out.append("".join(chunks))
        except Exception:
            continue
    return out


def mx_records(name):
    """Return a list of MX exchange hostnames (compression pointers resolved
    against the original response message)."""
    out = []
    for _t, rdata, msg in _query(name, 15):
        try:
            pos, labels, jumps = 2, [], 0
            while True:
                if jumps > 32 or pos >= len(rdata):
                    break
                length = rdata[pos]
                if length == 0:
                    break
                if length & 0xC0 == 0xC0:
                    pointer = ((rdata[pos] << 8) | rdata[pos + 1]) & 0x3FFF
                    labels.append(_parse_name(msg, pointer)[0])
                    break
                pos += 1
                labels.append(rdata[pos:pos + length].decode("ascii", "replace"))
                pos += length
                jumps += 1
            exchange = ".".join(x for x in labels if x)
            if exchange:
                out.append(exchange)
        except Exception:
            continue
    return out


def caa_records(name):
    """Return a list of (flags, tag, value) CAA tuples."""
    out = []
    for _t, rdata, _msg in _query(name, 257):
        if len(rdata) < 3:
            continue
        flags = rdata[0]
        tag_len = rdata[1]
        tag = rdata[2:2 + tag_len].decode("ascii", "replace")
        value = rdata[2 + tag_len:].decode("ascii", "replace")
        out.append((flags, tag, value))
    return out
