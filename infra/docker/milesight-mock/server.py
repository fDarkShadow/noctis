#!/usr/bin/env python3
"""Milesight network camera vb.htm mock (CVE-2016-2359).

vb.htm answers each command of the query with "OK <name>[=<value>]",
"NG <name>" or "UW <name>"; without credentials it answers 401. The reply
quoted for the bypass request is
    NG checkpassword
    UW pageUW main_typeUW sub_type

MILESIGHT_MODE:
  vuln    — a request carrying checkpassword runs its commands without
            credentials (the bypass); any other request gets 401.
  patched — every vb.htm request without credentials gets 401 (the 401 page
            quotes the requested URL, so the command names appear in it).
  noauth  — authentication disabled: vb.htm answers every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("MILESIGHT_MODE", "patched")

INDEX = """<html><head><title>Network Camera</title></head>
<body><script>location.href="/login.html";</script></body></html>
"""

KNOWN = {"checkpassword"}


def vb_reply(query):
    out = []
    for name, value in parse_qsl(query, keep_blank_values=True):
        if name == "checkpassword":
            # Empty password: refused, but the request is now let through.
            out.append("NG checkpassword\n")
        elif name in KNOWN:
            out.append("OK %s\n" % name)
        else:
            out.append("UW %s" % name)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        body = ("<html><head><title>401 Unauthorized</title></head><body>"
                "<h1>401 Unauthorized</h1><p>Authorization required for %s</p>"
                "</body></html>" % self.path)
        self._send(401, body, extra={"WWW-Authenticate": 'Basic realm="Network Camera"'})

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/", "/index.html"):
            self._send(200, INDEX)
        elif parts.path == "/vb.htm":
            names = [n for n, _ in parse_qsl(parts.query, keep_blank_values=True)]
            if MODE == "noauth" or (MODE == "vuln" and "checkpassword" in names):
                self._send(200, vb_reply(parts.query), ct="text/plain")
            else:
                self._unauthorized()
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
