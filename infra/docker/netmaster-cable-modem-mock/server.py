#!/usr/bin/env python3
"""Netmaster / Teknotel cable modem SNMP mock (CVE-2014-4862).

NETMASTER_MODE=vuln:     sysDescr names VENDOR: TEKNOTEL and 1.3.6.1.4.1.4491.2.4.1.1.6.1.2.0
                         returns the device password (an OCTET STRING).
NETMASTER_MODE=patched:  same sysDescr; the password object answers noSuchName.
NETMASTER_MODE=allany:   honeypot answering EVERY OID with an OCTET STRING (the feed's
                         non-existent-OID control must reject it).
Test scaffolding only: it echoes the request's version/community/request-id/OIDs.
"""
import os
import socket

MODE = os.environ.get("NETMASTER_MODE", "patched")
PORT = int(os.environ.get("SNMP_PORT", "161"))
SYSDESCR = b"<<HW_REV: V1.0; VENDOR: TEKNOTEL; BOOTR: 1.0; SW_REV: 2.4.1; MODEL: TW-3000>>"
PASSWORD = b"Nm-s3cret-pw"
SYS_OID = bytes.fromhex("2b06010201010100")
PW_OID = bytes.fromhex("2b06010401a30b0204010106010200")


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
        oids.append(tlv(otag, ocontent))
    return version_raw, community, community_raw, reqid_raw, oids


def build_response(version_raw, community_raw, reqid_raw, oids):
    varbinds = b""
    err = 0
    for idx, oid_raw in enumerate(oids, 1):
        oid = oid_raw[2:]  # strip tag + (short) length
        if oid == SYS_OID:
            val = tlv(0x04, SYSDESCR)
        elif oid == PW_OID and MODE in ("vuln", "allany"):
            val = tlv(0x04, PASSWORD)
        elif MODE == "allany":
            val = tlv(0x04, b"anything")
        else:
            val = b"\x05\x00"
            err = err or 2
        varbinds += tlv(0x30, oid_raw + val)
    zero = tlv(0x02, b"\x00")
    status = tlv(0x02, bytes([err]))
    index = tlv(0x02, bytes([1 if err else 0]))
    pdu = tlv(0xA2, reqid_raw + status + index + tlv(0x30, varbinds))  # GetResponse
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
