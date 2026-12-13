#!/usr/bin/env python3
"""Mock for Novell GroupWise WebAccess < 8.03 User.interface traversal (CVE-2012-0410).

Feed: tests/vulnerabilities/novell-groupwise/CVE-2012-0410.yaml

GROUPWISE_WA_MODE:
  vuln     — /gw/webacc?User.interface=/../webacc/wml renders the WML interface
  patched  — 8.03: the traversal is rejected, the default HTML interface is served
  reflect  — catch-all page that echoes the query (<wml> included) for every
             User.interface value: control request must keep the feed silent
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GROUPWISE_WA_MODE", "patched")
WML = ('<?xml version="1.0"?><wml><template><do type="accept" label="Login"/></template>'
       '<card id="login" title="Novell GroupWise"><onevent type="onenterforward"/>'
       '<p>Novell GroupWise WebAccess</p></card></wml>')
HTML = "<html><head><title>Novell GroupWise WebAccess</title></head><body>Login</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        iface = parse_qs(u.query).get("User.interface", [""])[0]
        if u.path != "/gw/webacc":
            return self._send(404, "<html><body>Not found</body></html>")
        if MODE == "reflect":
            return self._send(200, WML + iface)
        if MODE == "vuln" and iface == "/../webacc/wml":
            return self._send(200, WML, "text/vnd.wap.wml")
        return self._send(200, HTML)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
