#!/usr/bin/env python3
# CA SiteMinder Web Agent login form — reflected XSS (CVE-2011-4054).
#
# SITEMINDER_MODE
#   vuln    : login.fcc prints target / postpreservationdata unencoded.
#   target  : only `target` is reflected unencoded (the other is encoded).
#   ppd     : only `postpreservationdata` is reflected unencoded.
#   patched : both fields are HTML-encoded.
#   echo    : every POST echoes its body (an echo server) — the witness
#             request must keep the feed from reporting it.
import os
from html import escape
from urllib.parse import parse_qs, unquote_plus, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SITEMINDER_MODE", "patched")
LOGIN = "/siteminderagent/forms/login.fcc"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, ppd, target):
        return ("<html><head><title>SiteMinder Login</title></head><body>"
                '<form method="POST"><input type="hidden" name="postpreservationdata" value="%s">'
                '<input type="hidden" name="target" value="%s"></form></body></html>' % (ppd, target))

    def do_GET(self):
        if urlsplit(self.path).path == LOGIN:
            self._send(200, self._page("", ""))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote_plus(raw))
            return
        if urlsplit(self.path).path != LOGIN:
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        q = parse_qs(raw)
        ppd = q.get("postpreservationdata", [""])[0]
        tgt = q.get("target", [""])[0]
        if MODE == "vuln":
            self._send(200, self._page(ppd, tgt))
        elif MODE == "target":
            self._send(200, self._page(escape(ppd), tgt))
        elif MODE == "ppd":
            self._send(200, self._page(ppd, escape(tgt)))
        else:
            self._send(200, self._page(escape(ppd), escape(tgt)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
