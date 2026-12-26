#!/usr/bin/env python3
"""Planet WGS managed switch mock: /util.js (HTTP and HTTPS) and SNMP v2c sysDescr (161/udp).

WGS_MODE: vuln (old script), patched (script of the fixed firmware), other_product (no switch
script), v1_vuln / v1_patched (size and markers of the hardware 1.0 scripts, CVE-2024-52320).
WGS_MODEL sets the SNMP system description; SNMP_OFF=1 starts no SNMP agent.
"""
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WGS_MODE", "patched")
MODEL = os.environ.get("WGS_MODEL", "WGS-804HPT")

SCRIPT = """function util_addClass(b,a){b.className=(b.className+" "+a).trim()}
function stringCheck3(id, minlen, maxlen) { return true; }
function stringCheck_psti(id, minlen, maxlen) {
    var el = document.getElementById(id);
%s    return el.value.length >= minlen;
}
"""
FIXED_LINES = "    //var el = el_src.trim();                   //To avoid hidden space is added\n"


BASE = "function util_addClass(b,a){}\nfunction stringCheck3(id, minlen, maxlen) { return true; }\n"
ADDED = "var d = document;\nfunction stringCheck_psti(id, minlen, maxlen) { return true; }\n"
V1 = {"v1_vuln": (BASE, 12755), "v1_patched": (BASE + ADDED, 18605)}


def v1_script(mode):
    text, size = V1[mode]
    return text + "/" * (size - len(text))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/util.js" and MODE != "other_product":
            code, body = 200, v1_script(MODE) if MODE in V1 else SCRIPT % (FIXED_LINES if MODE == "patched" else "")
        else:
            code, body = 404, "Not Found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/x-javascript")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def enc_len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, content):
    return bytes([tag]) + enc_len(len(content)) + content


def read_tlv(buf, i):
    tag, first = buf[i], buf[i + 1]
    if first < 0x80:
        size, start = first, i + 2
    else:
        count = first & 0x7F
        size = int.from_bytes(buf[i + 2:i + 2 + count], "big")
        start = i + 2 + count
    return tag, buf[start:start + size], start + size


def answer(data):
    _, message, _ = read_tlv(data, 0)
    vtag, version, i = read_tlv(message, 0)
    ctag, community, i = read_tlv(message, i)
    if community != b"public":
        return None
    _, pdu, _ = read_tlv(message, i)
    rtag, reqid, j = read_tlv(pdu, 0)
    _, _, j = read_tlv(pdu, j)
    _, _, j = read_tlv(pdu, j)
    _, varbinds, _ = read_tlv(pdu, j)
    out, k = b"", 0
    while k < len(varbinds):
        _, varbind, k = read_tlv(varbinds, k)
        otag, oid, _ = read_tlv(varbind, 0)
        out += tlv(0x30, tlv(otag, oid) + tlv(0x04, MODEL.encode()))
    zero = tlv(0x02, b"\x00")
    response = tlv(0xA2, tlv(rtag, reqid) + zero + zero + tlv(0x30, out))
    return tlv(0x30, tlv(vtag, version) + tlv(ctag, community) + response)


def snmp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", int(os.environ.get("SNMP_PORT", "161"))))
    while True:
        data, addr = s.recvfrom(65535)
        try:
            reply = answer(data)
        except (IndexError, ValueError):
            continue
        if reply:
            s.sendto(reply, addr)


if __name__ == "__main__":
    if os.environ.get("SNMP_OFF") != "1":
        threading.Thread(target=snmp, daemon=True).start()
    serve(Handler, HTTPServer, int(os.environ.get("HTTP_PORT", "80")), int(os.environ.get("HTTPS_PORT", "443")))
