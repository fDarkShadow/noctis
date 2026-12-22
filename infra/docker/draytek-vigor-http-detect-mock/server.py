#!/usr/bin/env python3
"""DrayTek Vigor web interface detection mock (no CVE).

DRAY_MODE
  vuln       / (title, isomorphicDir script, Server: DWS) and /weblogin.htm (login title, DrayTek, fwver)
  weblogin   only /weblogin.htm, the model is in its >Vigor 2862< heading
  uimodel    only /weblogin.htm without a model; POST /cgi-bin/mainfunction.cgi answers "Vigor3900"
  picture    only /weblogin.htm without a model; /images/login.png serves a picture (no model in the
             public table, so the finding reports model unknown)
  honeypot   only a `Server: DrayTek/Vigor2130` header, no page (not reported)
  patched    nothing served (404)
  html       200 generic page on every path (not reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DRAY_MODE", "patched")
FRONT = ('<html><head><title>Vigor 2862 Series</title>'
         '<script>var isomorphicDir = "sc_vigor/sc/";</script></head><body>login</body></html>')
LOGIN_MODEL = ('<html><head><title>Vigor Login Page</title></head><body>DrayTek Corp. '
               '<span>Vigor 2862</span>'
               '<script>var c={fwver:"4.4.2.1",issecmodel:parseInt("0"),isfiber:parseInt("0")};</script>'
               '</body></html>').replace("<span>Vigor 2862</span>", ">Vigor 2862<")
LOGIN_NOMODEL = ('<html><head><title>Vigor Login Page</title></head><body>DrayTek Corp. '
                 '<script>var c={fwver:"3.9.7_BT",issecmodel:parseInt("0"),isfiber:parseInt("0")};</script>'
                 '</body></html>')
PICTURE = b"\x89PNG\r\n\x1a\n" + b"noctis-vigor-picture"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", server=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "html":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "honeypot":
            return self._send(404, "Not found", server="DrayTek/Vigor2130 UPnP/1.0 miniupnpd/1.0")
        if MODE == "vuln":
            if path == "/":
                return self._send(200, FRONT, server="DWS")
            if path == "/weblogin.htm":
                return self._send(200, LOGIN_MODEL)
        if MODE == "weblogin" and path == "/weblogin.htm":
            return self._send(200, LOGIN_MODEL)
        if MODE in ("uimodel", "picture") and path == "/weblogin.htm":
            return self._send(200, LOGIN_NOMODEL)
        if MODE == "picture" and path == "/images/login.png":
            return self._send(200, PICTURE, "image/png")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode(errors="replace")
        if MODE == "uimodel" and urlsplit(self.path).path == "/cgi-bin/mainfunction.cgi" and "action=get_ui_model" in data:
            return self._send(200, "Vigor3900", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
