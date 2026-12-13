#!/usr/bin/env python3
"""Thomson CableHome Gateway SNMP mock — account and hardcoded password disclosure.

SNMP_MODE=vuln:     communities "public" and "private" answer sysDescr (Thomson CableHome Gateway) and the
                    vendor objects with the account name and the password.
SNMP_MODE=patched:  same sysDescr, but the vendor objects answer NULL.
SNMP_MODE=allcomm:  honeypot answering EVERY community like vuln (control must reject it).
SNMP_MODE=other:    vendor objects served, sysDescr names another product (feed skips it).

Minimal BER only — test scaffolding, not an SNMP stack. Echoes SNMP version (v1/v2c).
"""
import os
import socket

MODE = os.environ.get("SNMP_MODE", "patched")
PORT = int(os.environ.get("SNMP_PORT", "161"))
USER_OID = bytes.fromhex("2b06010401a30b02040101060101" + "00")
PW_OID = bytes.fromhex("2b06010401a30b0204010106010200")
SYSDESCR_OID = bytes.fromhex("2b06010201010100")
USER = b"admin"
PASSWORD = b"Uq-4GIt3M"


def enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + enc_len(len(content)) + content


def read_tlv(buf, i):
    tag = buf[i]
    first = buf[i + 1]
    if first < 0x80:
        ln, j = first, i + 2
    else:
        nb = first & 0x7F
        ln = int.from_bytes(buf[i + 2:i + 2 + nb], "big")
        j = i + 2 + nb
    return tag, buf[j:j + ln], j + ln


def parse_request(data):
    _, seq, _ = read_tlv(data, 0)
    vtag, vc, i = read_tlv(seq, 0)
    ctag, cc, i = read_tlv(seq, i)
    _pt, pc, _ = read_tlv(seq, i)
    rtag, rc, j = read_tlv(pc, 0)
    _e, _ec, j = read_tlv(pc, j)
    _e2, _e2c, j = read_tlv(pc, j)
    _vt, vbl, j = read_tlv(pc, j)
    oids = []
    k = 0
    while k < len(vbl):
        _t, vbc, k = read_tlv(vbl, k)
        _ot, oc, _ = read_tlv(vbc, 0)
        oids.append(oc)
    return tlv(vtag, vc), cc.decode("latin1"), tlv(ctag, cc), tlv(rtag, rc), oids


def value_for(oid):
    if oid == SYSDESCR_OID:
        name = b"Other Corp Gateway" if MODE == "other" else b"Thomson CableHome Gateway"
        return tlv(0x04, name)
    if MODE in ("vuln", "allcomm", "other"):
        if oid == USER_OID:
            return tlv(0x04, USER)
        if oid == PW_OID:
            return tlv(0x04, PASSWORD)
    return tlv(0x05, b"")


def build_response(version_raw, community_raw, reqid_raw, oids):
    vbs = b"".join(tlv(0x30, tlv(0x06, o) + value_for(o)) for o in oids)
    zero = tlv(0x02, b"\x00")
    pdu = tlv(0xA2, reqid_raw + zero + zero + tlv(0x30, vbs))
    return tlv(0x30, version_raw + community_raw + pdu)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        try:
            version_raw, community, community_raw, reqid_raw, oids = parse_request(data)
        except Exception:
            continue
        if MODE != "allcomm" and community not in ("public", "private"):
            continue
        s.sendto(build_response(version_raw, community_raw, reqid_raw, oids), addr)


if __name__ == "__main__":
    main()
