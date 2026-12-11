#!/usr/bin/env python3
"""mini_httpd (acme.com) mock for CVE-2015-1548.

mini_httpd <= 1.21 formats the status line into `char buf[10000]` with snprintf
and then sends snprintf's *return value* many bytes of it, so a protocol token
longer than 10000 bytes makes it send adjacent stack memory. The mock reads the
raw request line (BaseHTTPRequestHandler would reject the 4-word line) and, in
vuln mode, answers a >10000-byte protocol token with a status line of exactly
len(protocol) + len(" 200 OK\r\n") bytes: the first 9999 protocol bytes, a NUL,
then "stack" bytes that contain `.\0index.html`.

MINI_MODE   vuln (default patched)  — leaks on a long protocol token
            patched                 — 1.30-style: long token answered 400, no memory
            always                  — returns `.\0index.html` in every reply body
                                      (control request also contains it → clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MINI_MODE", "patched")
SERVER = "mini_httpd/1.21 14apr2014" if MODE != "patched" else "mini_httpd/1.30 26Oct2018"
INDEX = b"<html><body>hello</body></html>\n"
LEAK_TAIL = b"\x10\x00\x00\x00" + b"/var/www\x00" + b".\x00index.html" + b"\x00" + b"\x7f\x00\x00\x01"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_one_request(self):
        try:
            line = self.rfile.readline(70000)
            if not line:
                self.close_connection = True
                return
            while True:  # headers
                h = self.rfile.readline(70000)
                if h in (b"\r\n", b"\n", b""):
                    break
            parts = line.rstrip(b"\r\n").split(None, 2)
            self.close_connection = True
            if len(parts) < 3:
                self._send(b"HTTP/1.0", 400, b"Bad Request", b"Can't parse request.\n")
                return
            proto = parts[2]
            if MODE == "vuln" and len(proto) > 10000:
                tail = b" 200 OK\r\n"
                total = len(proto) + len(tail)
                head = proto[:9999] + b"\x00" + LEAK_TAIL
                head = head.ljust(total, b"\x00")[:total]
                hdr = (f"Server: {SERVER}\r\nContent-Type: text/html\r\nContent-Length: {len(INDEX)}\r\n"
                       "Connection: close\r\n\r\n").encode()
                self.wfile.write(head + hdr + INDEX)
            elif MODE == "patched" and len(proto) > 10000:
                self._send(b"HTTP/1.0", 400, b"Bad Request", b"Can't parse request.\n")
            else:
                body = INDEX + (b"<!-- .\x00index.html -->" if MODE == "always" else b"")
                self._send(b"HTTP/1.0", 200, b"OK", body)
        except Exception:
            self.close_connection = True

    def _send(self, proto, code, title, body):
        hdr = (f"{proto.decode()} {code} {title.decode()}\r\nServer: {SERVER}\r\n"
               f"Content-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        self.wfile.write(hdr + body)
        self.wfile.flush()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
