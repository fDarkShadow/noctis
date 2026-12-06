#!/usr/bin/env python3
"""HP JetDirect SNMP agent mock for CVE-2002-1048 (password readable over SNMP).

Answers SNMP v1 and v2c GetRequests for the community $JETDIRECT_COMMUNITY
(default "public") on UDP $SNMP_PORT (default 161). Modes ($JETDIRECT_MODE):

  vuln     gdPasswords (.1.3.6.1.4.1.11.2.3.9.1.1.13.0) holds the Web JetAdmin
           device password as old JetDirect cards store it: "<password>=108;"
           followed by NUL padding (a 256-byte OCTET STRING, long-form length
           04 82 01 00 as in the 2003 Bugtraq dump). Other OIDs: noSuchName.
  vuln_npcfg
           the configuration password OID cited by NVD
           (.1.3.6.1.4.1.11.2.3.9.4.2.1.3.9.1.1.0) returns the password as a
           plain string; gdPasswords and everything else: noSuchName.
  patched  firmware X.22.09+: gdPasswords is still answered but blanked (256
           NUL bytes); the configuration password OID is noSuchName.
  anyoid   a non-HP agent that answers EVERY OID with the same string (a
           catch-all / honeypot agent) — the feed must not report it.

Only enough BER for GetRequest → GetResponse; test scaffolding, not an SNMP stack.
"""
import os
import socket

MODE = os.environ.get("JETDIRECT_MODE", "patched")
PORT = int(os.environ.get("SNMP_PORT", "161"))
COMMUNITY = os.environ.get("JETDIRECT_COMMUNITY", "public")
PASSWORD = os.environ.get("JETDIRECT_PASSWORD", "NoctisPw7")

GD_PASSWORDS = bytes.fromhex("2b060104010b0203090101 0d00".replace(" ", ""))
NP_CFG_PASSWORD = bytes.fromhex("2b060104010b020309040201030901 0100".replace(" ", ""))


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


def value_for(oid):
    """OCTET STRING content for oid, or None (no such object)."""
    if MODE == "anyoid":
        return b"Catch-all SNMP agent"
    if oid == GD_PASSWORDS:
        if MODE == "vuln":
            return (PASSWORD.encode() + b"=108;").ljust(256, b"\x00")
        if MODE == "patched":
            return b"\x00" * 256
    if oid == NP_CFG_PASSWORD and MODE == "vuln_npcfg":
        return PASSWORD.encode()
    return None


def handle(data):
    _, seq, _ = read_tlv(data, 0)
    i = 0
    vtag, vcontent, i = read_tlv(seq, i)
    version = int.from_bytes(vcontent, "big")
    _ctag, ccontent, i = read_tlv(seq, i)
    if ccontent.decode("latin1") != COMMUNITY:
        return None  # wrong community: silent, like a real agent
    ptag, pcontent, _ = read_tlv(seq, i)
    if ptag != 0xA0:
        return None
    j = 0
    rtag, rcontent, j = read_tlv(pcontent, j)
    _, _, j = read_tlv(pcontent, j)
    _, _, j = read_tlv(pcontent, j)
    _, vbl, _ = read_tlv(pcontent, j)
    oids = []
    k = 0
    while k < len(vbl):
        _, vb, k = read_tlv(vbl, k)
        _, ocontent, _ = read_tlv(vb, 0)
        oids.append(ocontent)

    err, err_idx, varbinds = 0, 0, b""
    for n, oid in enumerate(oids, 1):
        val = value_for(oid)
        if val is None:
            if version == 0:  # SNMPv1: noSuchName, varbinds echoed with NULL
                if err == 0:
                    err, err_idx = 2, n
                val_tlv = tlv(0x05, b"")
            else:  # SNMPv2c: noSuchObject exception per varbind
                val_tlv = tlv(0x80, b"")
        else:
            val_tlv = tlv(0x04, val)
        varbinds += tlv(0x30, tlv(0x06, oid) + val_tlv)
    if err:
        varbinds = b"".join(tlv(0x30, tlv(0x06, o) + tlv(0x05, b"")) for o in oids)
    pdu = tlv(0xA2, tlv(rtag, rcontent) + tlv(0x02, bytes([err])) + tlv(0x02, bytes([err_idx])) + tlv(0x30, varbinds))
    return tlv(0x30, tlv(vtag, vcontent) + tlv(0x04, ccontent) + pdu)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        data, addr = s.recvfrom(65535)
        try:
            reply = handle(data)
        except Exception:
            continue
        if reply:
            s.sendto(reply, addr)


if __name__ == "__main__":
    main()
