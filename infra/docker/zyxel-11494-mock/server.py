#!/usr/bin/env python3
"""Zyxel P-6101C HEAD bypass (CVE-2024-11494).

P6101C_MODE: vuln / patched (HEAD refused too) / other (a public frameset site with no password).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("P6101C_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=(), head=False):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(data)

    FRAMES = ('<html><head>\n</head>\n<frameset rows="13%,87%">\n<frame src="/cgi-bin/status.asp" name="header">\n'
              '<frame name="main" src="/cgi-bin/status_deviceinfo.asp">\n</frameset></html>\n')
    DENIED = ('<HTML><HEAD><TITLE>401 Unauthorized</TITLE></HEAD>\n<BODY><H1>401 Unauthorized</H1>\n'
              'Your client does not have permission to get URL /cgi-bin/index.asp from this server.\n</BODY></HTML>\n')
    AUTH = (("WWW-Authenticate", 'Basic realm="P-6101C"'),)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, self.FRAMES)
        self._send(401, self.DENIED, headers=self.AUTH)

    def do_HEAD(self):
        if MODE == "vuln" or MODE == "other":
            # the device sends the page body with its HEAD reply
            return self._send(200, self.FRAMES)
        self._send(401, self.DENIED, headers=self.AUTH)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
