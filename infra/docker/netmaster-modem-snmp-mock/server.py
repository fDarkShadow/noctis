#!/usr/bin/env python3
"""Netmaster (Teknotel) wireless cable modem SNMP mock — CVE-2014-4862.

SNMP_MODE=vuln:    sysDescr names "VENDOR: TEKNOTEL" and the vendor object
                   1.3.6.1.4.1.4491.2.4.1.1.6.1.2.0 returns the admin password.
SNMP_MODE=patched: same sysDescr, but the password object returns an empty string.
SNMP_MODE=allvalues: TEKNOTEL sysDescr and a printable string for EVERY other OID
                   (the feed's control OID must suppress it).
SNMP_MODE=other:   another vendor's sysDescr; the password OID would still answer
                   (the feed's vendor gate must keep it from being reported).

Only enough BER to echo the request's version/community/request-id back in a
GetResponse — this is test scaffolding, not a general SNMP stack.
"""
import os
import socket

MODE = os.environ.get("SNMP_MODE", "patched")
PORT = int(os.environ.get("SNMP_PORT", "161"))
PW_OID = bytes.fromhex("2b06010401a30b02040101060102" "00")
SYSDESCR_OID = bytes.fromhex("2b06010201010100")
PASSWORD = b"Sup3rS3cret"


def enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = []
    while n > 0:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(b)]) + bytes(b)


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
    _, seq, _ = read_tlv(data, 0)              # outer SEQUENCE
    i = 0
    vtag, vcontent, i = read_tlv(seq, i)        # version INTEGER
    version_raw = tlv(vtag, vcontent)
    ctag, ccontent, i = read_tlv(seq, i)        # community OCTET STRING
    community = ccontent.decode("latin1")
    community_raw = tlv(ctag, ccontent)
    _ptag, pcontent, _ = read_tlv(seq, i)       # PDU (0xA0 GetRequest)
    j = 0
    rtag, rcontent, j = read_tlv(pcontent, j)   # request-id
    reqid_raw = tlv(rtag, rcontent)
    _etag, _ec, j = read_tlv(pcontent, j)       # error-status
    _e2, _e2c, j = read_tlv(pcontent, j)        # error-index
    _vbltag, vbl, j = read_tlv(pcontent, j)     # varbind list SEQUENCE
    oids = []
    k = 0
    while k < len(vbl):
        _vbtag, vbcontent, k = read_tlv(vbl, k)  # varbind SEQUENCE
        otag, ocontent, _ = read_tlv(vbcontent, 0)  # OID
        oids.append((otag, ocontent))
    return version_raw, community, community_raw, reqid_raw, oids


def value_for(oid):
    if oid == SYSDESCR_OID:
        if MODE == "other":
            return b"Acme Router 1.0"
        return b"VENDOR: TEKNOTEL; HW_REV: 1.0; SW_REV: 2.3.4"
    if oid == PW_OID:
        return b"" if MODE == "patched" else PASSWORD
    if MODE == "allvalues":
        return b"anything"
    return None


def build_response(version_raw, community_raw, reqid_raw, oids):
    varbinds = b""
    for otag, ocontent in oids:
        val = value_for(ocontent)
        oid_tlv = tlv(otag, ocontent)
        varbinds += tlv(0x30, oid_tlv + (tlv(0x04, val) if val is not None else b"\x05\x00"))
    zero = tlv(0x02, b"\x00")
    pdu = tlv(0xA2, reqid_raw + zero + zero + tlv(0x30, varbinds))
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
        if community != "public":
            continue
        s.sendto(build_response(version_raw, community_raw, reqid_raw, oids), addr)


if __name__ == "__main__":
    main()
