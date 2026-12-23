#!/usr/bin/env python3
"""Fortinet FortiMail SNMP agent mock.

Answers an SNMP v2c GET with the community "public": fmlSysVersion.0 carries the firmware version.
SNMP_MODE=vuln:     an 8.0.1 release.
SNMP_MODE=patched:  an 8.0.2 release.
SNMP_MODE=other:    another agent, which has no such object.
FML_VERSION:        overrides the version string.

Only enough BER to echo the request back in a GetResponse, not a general SNMP stack.
"""
import os
import socket

MODE = os.environ.get("SNMP_MODE", "patched")
PORT = int(os.environ.get("SNMP_PORT", "161"))
DEFAULTS = {"vuln": "v8.0,build0400,260901 (8.0.1 GA)", "patched": "v8.0,build0420,261005 (8.0.2 GA)"}
VERSION = (os.environ.get("FML_VERSION") or DEFAULTS.get(MODE, DEFAULTS["patched"])).encode()
# 1.3.6.1.4.1.12356.105.1.3.0 (FORTINET-FORTIMAIL-MIB fmlSysVersion)
VERSION_OID = bytes.fromhex("060b2b06010401e04469010300")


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
    for oid_raw in oids:
        known = MODE != "other" and oid_raw == VERSION_OID
        value = tlv(0x04, VERSION) if known else tlv(0x80, b"")  # noSuchObject
        varbinds += tlv(0x30, oid_raw + value)
    zero = tlv(0x02, b"\x00")
    pdu = tlv(0xA2, reqid_raw + zero + zero + tlv(0x30, varbinds))  # GetResponse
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
            continue  # wrong community: silent
        s.sendto(build_response(version_raw, community_raw, reqid_raw, oids), addr)


if __name__ == "__main__":
    main()
