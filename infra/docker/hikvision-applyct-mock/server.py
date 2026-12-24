#!/usr/bin/env python3
# APPLYCT_MODE: vuln (Fastjson follows the JdbcRowSetImpl dataSourceName with an LDAP lookup), patched.
import json
import os
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("APPLYCT_MODE", "patched")


def _ber(tag, content):
    """One BER TLV (short or long definite length)."""
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + content


def _ldap_lookup(host_port, dn):
    """Do what a JVM's JNDI LDAP lookup does: anonymous bind, then a search
    whose base DN is the URL path. Nothing is fetched over HTTP."""
    host, _, port = host_port.rpartition(":")
    if not host:
        host, port = host_port, "389"
    with socket.create_connection((host, int(port)), timeout=5) as s:
        s.settimeout(5)
        # BindRequest v3, empty name, simple auth "" (bytes sent by Log4j 2.14.1)
        s.sendall(bytes.fromhex("300c020101600702010304008000"))
        if not s.recv(4096).startswith(b"\x30"):
            return
        search = (_ber(0x04, dn.encode()) + _ber(0x0a, b"\x00") + _ber(0x0a, b"\x03")
                  + _ber(0x02, b"\x00") + _ber(0x02, b"\x00") + _ber(0x01, b"\x00")
                  + _ber(0x87, b"objectClass") + _ber(0x30, b""))
        s.sendall(_ber(0x30, _ber(0x02, b"\x02") + _ber(0x63, search)))
        s.recv(4096)
        s.sendall(bytes.fromhex("30050201034200"))  # UnbindRequest


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, '{"code":"404"}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/bic/ssoService/v1/applyCT":
            self._send(404, '{"code":"404"}')
            return
        if MODE == "vuln":
            try:
                source = json.loads(raw)["b"]["dataSourceName"]
                hostport, _, dn = source.removeprefix("ldap://").partition("/")
                _ldap_lookup(hostport, dn)
            except (ValueError, KeyError, TypeError, OSError):
                pass
        self._send(200, '{"code":"0x26e10001","msg":"invalid ticket"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
