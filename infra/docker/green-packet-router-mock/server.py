#!/usr/bin/env python3
"""Green Packet router mock — ajax.cgi tag_ipPing command injection.

GREENPACKET_MODE
  vuln     the pip parameter is passed to a shell: `127.0.0.1&id&` also runs `id`
  patched  the pip parameter is validated, the ping page answers 200 without extra output
  echo     the page reflects the request line but runs nothing
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("GREENPACKET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/ajax.cgi":
            self._send(404, "Not found")
            return
        q = parse_qs(u.query)
        if q.get("action") != ["tag_ipPing"]:
            self._send(404, "Not found")
            return
        pip = q.get("pip", [""])[0]
        out = "PING %s: 56 data bytes\n64 bytes from 127.0.0.1: seq=0 ttl=64 time=0.2 ms\n" % pip.split("&")[0]
        if MODE == "vuln" and "&id&" in pip and self.headers.get("X-Requested-With") == "XMLHttpRequest" \
                and "manage_dping.php" in (self.headers.get("Cookie") or ""):
            out += "uid=0(root) gid=0(root) groups=0(root)\n"
        elif MODE == "echo":
            out += "request: %s\n" % self.path
        self._send(200, out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
