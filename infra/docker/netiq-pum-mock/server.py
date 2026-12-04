#!/usr/bin/env python3
"""NetIQ Privileged User Manager (unifid) AMF mock — CVE-2012-5930/5931/5932.

POST / with Content-Type application/x-amf:
  * SPF.Util.callModuleEx auth.login (bad credentials) → onResult with
    "Invalid user name or password", the version and the `svc` service name.
  * SPF.Util.callModuleA ldapagnt.eval:
      vuln (2.3.1): needs the right svc_name; "runs" the Perl content — when it
        is the IO::Socket::INET beacon, performs the GET /<token> to the given
        host:port — and answers onResult/null (vuln_silent: no answer).
      patched (2.3.2): onResult carrying an Error object (generic "Access denied",
        so the feed must reject any Error key, not only the known refusal texts).
GET / → the login page title.
"""
import os
import re
import socket
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from mocklib import serve

MODE = os.environ.get("NETIQ_PUM_MODE", "patched")
# vuln_silent: vulnerable 2.3.1 whose eval call never answers (the behaviour
# Metasploit reports) — exercises the version fallback branch.
VULN_MODE = MODE in ("vuln", "vuln_silent")
SILENT_EVAL = MODE == "vuln_silent"
VERSION = "2.3.1" if VULN_MODE else "2.3.2"
SVC_NAME = b"npum_svc1"


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


def amf_str(s):
    if isinstance(s, str):
        s = s.encode()
    return struct.pack(">H", len(s)) + s


def amf_obj(pairs):
    out = b"\x03"
    for k, v in pairs:
        out += amf_str(k)
        if isinstance(v, list):
            out += amf_obj(v)
        elif v is None:
            out += b"\x05"
        else:
            out += b"\x02" + amf_str(v)
    return out + b"\x00\x00\x09"


def amf_reply(body_obj):
    return (b"\x00\x00\x00\x00\x00\x01" + amf_str("/1/onResult") + amf_str("null")
            + b"\xff\xff\xff\xff" + body_obj)


def run_perl_beacon(code):
    """Emulate the evaluated Perl: only the IO::Socket::INET beacon is honoured."""
    m = re.search(rb'PeerAddr=>"([^"]+)",PeerPort=>(\d+).*?GET (/[A-Za-z0-9_-]+) HTTP', code, re.S)
    if not m:
        return
    host, port, path = m.group(1).decode(), int(m.group(2)), m.group(3).decode()
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            s.recv(1024)
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/x-amf"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><head><title>NetIQ Privileged User Manager</title></head>"
                            "<body><h1>NetIQ Privileged User Manager</h1></body></html>",
                       "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n) if n else b""
        ctype = self.headers.get("Content-Type", "")
        if self.path != "/" or "application/x-amf" not in ctype:
            self._send(404, "Not found", "text/plain")
            return

        if b"\x00\x15SPF.Util.callModuleEx" in body and b"\x02\x00\x05login" in body:
            self._send(200, amf_reply(amf_obj([
                ("message", "Invalid user name or password"),
                ("version", VERSION),
                ("svc", SVC_NAME),
            ])))
            return

        if b"\x00\x14SPF.Util.callModuleA" in body and b"\x02\x00\x08ldapagnt" in body \
                and b"\x02\x00\x04eval" in body:
            if not VULN_MODE:
                self._send(200, amf_reply(amf_obj([
                    ("Error", [("code", "403"),
                               ("message", "Access denied")]),
                ])))
                return
            # The service name must be the one the login reply handed out.
            if b"\x00\x08svc_name\x02" + amf_str(SVC_NAME) not in body:
                self._send(200, amf_reply(amf_obj([
                    ("Error", [("code", "404"), ("message", "No module available")]),
                ])))
                return
            i = body.find(b"\x00\x07content\x02")
            if i < 0:
                self._send(400, "bad request", "text/plain")
                return
            i += len(b"\x00\x07content\x02")
            (clen,) = struct.unpack(">H", body[i:i + 2])
            content = body[i + 2:i + 2 + clen]
            if len(content) != clen or not content.endswith(b"\n\n1;"):
                self._send(400, "bad request", "text/plain")
                return
            run_perl_beacon(content)
            if SILENT_EVAL:
                self.close_connection = True
                return
            self._send(200, amf_reply(b"\x05"))
            return

        self._send(200, amf_reply(amf_obj([
            ("Error", [("code", "404"), ("message", "No module available")]),
        ])))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
