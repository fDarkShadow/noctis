#!/usr/bin/env python3
"""PAN-OS GlobalProtect portal mock: login page, CAS prelogin token and SNMP panSysSwVersion (161/udp).

PANOS_MODE: vuln | patched | snmp_vuln | snmp_patched | other.
PANOS_VERSION / PANOS_SW_VERSION override the announced release (token / SNMP)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve
import base64
import json
import socket
import threading

MODE = os.environ.get("PANOS_MODE", "patched")
CAS = MODE in ("vuln", "patched")
VERSION = os.environ.get("PANOS_VERSION") or ("10.1.11-h1" if MODE == "patched" else "10.1.11")
SW_VERSION = os.environ.get("PANOS_SW_VERSION") or ("9.1.17" if MODE == "snmp_patched" else "9.1.16-h3")


def prelogin():
    b64u = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    token = b64u({"alg": "RS256"}) + "." + b64u({"PanOSversion": VERSION, "iss": "noctis-mock"}) + ".c2ln"
    form = '<html><body><form method="POST"><input type="hidden" name="Token" value="%s"></form></body></html>' % token
    req = base64.b64encode(form.encode()).decode() if CAS else base64.b64encode(b"<html>saml</html>").decode()
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<prelogin-response>\n<status>Success</status>\n<msg></msg>\n"
            "<cas-auth>%s</cas-auth>\n<saml-auth-method>POST</saml-auth-method>\n<saml-request>%s</saml-request>\n"
            "</prelogin-response>\n" % ("yes" if CAS else "no", req))



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/global-protect/login.esp" and MODE != "other":
            return self._send(200, "<html><head><title>GlobalProtect</title></head><body>GlobalProtect Portal</body></html>")
        if self.path == "/global-protect/prelogin.esp" and MODE != "other":
            return self._send(200, prelogin(), "application/xml")
        self._send(404, "Not found")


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
        out += tlv(0x30, tlv(otag, oid) + tlv(0x04, SW_VERSION.encode()))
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
    threading.Thread(target=snmp, daemon=True).start()
    serve(Handler, HTTPServer)
