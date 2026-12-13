#!/usr/bin/env python3
"""Digital Scribe mock — register.php 'title' / 'last' POST fields reflected.

DSCRIBE_REG_MODE: vuln (echoed raw), patched (HTML-encoded), echo (not Digital Scribe:
reflects every POST body on every path). The app may live under /DigitalScribe or /digitalscribe.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DSCRIBE_REG_MODE", "patched")


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        path = urlsplit(self.path).path
        for pre in ("/DigitalScribe", "/digitalscribe"):
            if path.startswith(pre + "/"):
                path = path[len(pre):]
        return path

    def do_GET(self):
        path = self._path()
        if MODE != "echo" and path == "/index.php":
            return self._send(200, "<HTML><HEAD><TITLE>Digital Scribe</TITLE></HEAD><BODY>Welcome</BODY></HTML>")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % "".join(form.values()))
        if self._path() == "/register.php":
            t, l = form.get("title", ""), form.get("last", "")
            if MODE != "vuln":
                t, l = esc(t), esc(l)
            return self._send(200, '<HTML><BODY><form>Title: <input name="title" value="%s"/>'
                                   'Last: <input name="last" value="%s"/></form></BODY></HTML>' % (t, l))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
