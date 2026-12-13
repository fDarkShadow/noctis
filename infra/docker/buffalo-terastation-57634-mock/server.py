#!/usr/bin/env python3
"""Buffalo TeraStation sync.cgi arbitrary file download mock (BID 57634).

TERASTATION_MODE:
  vuln     sync.cgi (gMode=log, gType=save) returns the file named by gKey
  patched  sync.cgi only serves files under the log directory: any other gKey is refused
  echo     honeypot: prints the request line for every path
  passwd   honeypot: every path answers the passwd body
  win      vuln, but the device is Windows-based: only the win.ini path exists
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TERASTATION_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n",
    "/windows/win.ini": "[fonts]\n[extensions]\n[mci extensions]\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<pre>%s</pre>" % self.path, "text/html")
        if MODE == "passwd":
            return self._send(200, FILES["/etc/passwd"])
        if u.path == "/cgi-bin/sync.cgi":
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            key = q.get("gKey", "")
            if q.get("gMode") == "log" and q.get("gType") == "save":
                if MODE in ("vuln", "win") and key in FILES and not (MODE == "win" and key == "/etc/passwd"):
                    return self._send(200, FILES[key])
                return self._send(404, "File not found")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
