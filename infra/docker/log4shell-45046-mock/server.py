#!/usr/bin/env python3
"""Mock Log4j2 app for CVE-2021-45046 (incomplete-fix follow-up to Log4Shell).

vuln    → Log4j 2.15.0 (fixed 2021-44228 but still affected by 2021-45046),
          fires a JNDI LDAP callback when a payload appears in a request header.
patched → Log4j 2.16.0, never calls back.
"""
import os
import re
import socket
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("LOG4J45046_MODE", "patched") == "vuln"

VULN_VERSION = "2.15.0"
PATCHED_VERSION = "2.16.0"

POM_PATH = "/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties"
POM_TEMPLATE = (
    "groupId=org.apache.logging.log4j\n"
    "artifactId=log4j-core\n"
    "version={version}\n"
)

_JNDI_RE = re.compile(r'\$\{jndi:ldap://([^/\}]+)/([^}\s]+)\}', re.IGNORECASE)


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


def _jndi_callback(values):
    """Perform a JNDI LDAP lookup for any payload found in the logged values
    (request headers and the URL-decoded request line)."""
    for value in values:
        m = _JNDI_RE.search(value)
        if m:
            try:
                _ldap_lookup(m.group(1), m.group(2))
            except Exception:
                pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VULN_MODE:
            _jndi_callback([self.headers[k] for k in self.headers]
                           + [urllib.parse.unquote(self.path)])

        path = self.path.split("?")[0]
        if path == POM_PATH:
            version = VULN_VERSION if VULN_MODE else PATCHED_VERSION
            self._send(200, POM_TEMPLATE.format(version=version))
        else:
            self._send(200, "OK\n")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
