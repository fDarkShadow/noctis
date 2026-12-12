#!/usr/bin/env python3
"""Netgear GS110TP web console mock (default admin password check).

GS110TP_MODE:
  vuln       POST pwd=password logs in (Set-Cookie), sysInfo needs that cookie
  patched    the default password is rejected: 200 login page, no cookie
  open       sysInfo served to everybody (no cookie needed): the anonymous control must suppress the finding
GS110TP_TITLE: page title of the login page (default "NetGear GS110TP"; another value = other device)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GS110TP_MODE", "patched")
TITLE = os.environ.get("GS110TP_TITLE", "NetGear GS110TP")
SID = "SID=7f3a9c2e51b84d60"

LOGIN = "<HTML><HEAD><TITLE>%s</TITLE></HEAD><BODY><form method=post><input name=pwd></form>%s</BODY></HTML>"
INFO = ("<HTML><BODY><table><tr><td>System Name</td><td>gs110tp</td></tr>"
        "<tr><td>Serial Number</td><td>2AB123456789</td></tr>"
        "<tr><td>Base MAC Address</td><td>00:11:22:33:44:55</td></tr></table></BODY></HTML>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Web Server")
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/base/main_login.html":
            return self._send(200, LOGIN % (TITLE, ""))
        if path == "/base/system/management/sysInfo.html":
            if MODE == "open" or (MODE == "vuln" and SID in self.headers.get("Cookie", "")):
                return self._send(200, INFO)
            return self._send(200, LOGIN % (TITLE, "<p>Please log in</p>"))
        self._send(404, "Not found")

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/base/main_login.html":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        if MODE in ("vuln", "open") and "pwd=password&" in body + "&":
            return self._send(200, LOGIN % (TITLE, "<p>Welcome</p>"), {"Set-Cookie": SID + "; path=/"})
        self._send(200, LOGIN % (TITLE, "<p>Wrong password</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
