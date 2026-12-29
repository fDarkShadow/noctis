#!/usr/bin/env python3
"""Junos FTP server + SNMP sysDescr mock for CVE-2025-59980.

FTP_MODE   vuln     users "anonymous" and "ftp" log in with any password
           patched  their password is checked: 530
           ftponly  only the user "ftp" is configured
SYSDESCR   answer to the SNMP community "public"; empty: SNMP stays silent
FTP_BANNER greeting (default the Junos one)
"""
import os
import socket
import socketserver
import threading

SYSDESCR = os.environ.get("SYSDESCR", "").encode()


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
        varbinds += tlv(0x30, oid_raw + tlv(0x04, SYSDESCR))
    zero = tlv(0x02, b"\x00")
    pdu = tlv(0xA2, reqid_raw + zero + zero + tlv(0x30, varbinds))  # GetResponse
    return tlv(0x30, version_raw + community_raw + pdu)


def snmp_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 161))
    while True:
        data, addr = s.recvfrom(65535)
        try:
            version_raw, community, community_raw, reqid_raw, oids = parse_request(data)
        except Exception:
            continue
        if community == "public" and SYSDESCR:
            s.sendto(build_response(version_raw, community_raw, reqid_raw, oids), addr)


MODE = os.environ.get("FTP_MODE", "patched")
BANNER = os.environ.get("FTP_BANNER", "router FTP server (Version 6.00LS) ready.")
OPEN = {"vuln": ("anonymous", "ftp"), "ftponly": ("ftp",)}.get(MODE, ())


class Ftp(socketserver.StreamRequestHandler):
    def reply(self, line):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        user = ""
        self.reply("220 " + BANNER)
        for raw in self.rfile:
            cmd, _, arg = raw.decode("latin-1").strip().partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                self.reply("331 Password required for %s." % arg)
            elif cmd == "PASS":
                if user in OPEN:
                    self.reply("230 User %s logged in." % user)
                else:
                    self.reply("530 Login incorrect.")
            elif cmd == "QUIT":
                self.reply("221 Goodbye.")
                return
            else:
                self.reply("502 Command not implemented.")


if __name__ == "__main__":
    threading.Thread(target=snmp_loop, daemon=True).start()
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer(("0.0.0.0", 21), Ftp).serve_forever()
