#!/usr/bin/env python3
# Mock for the SurgeFTP web administration (/cgi/surgeftpmgr.cgi) stored XSS in mirror settings.
#
#   SURGEFTP_MODE=vuln      : mirror settings are stored and printed back unescaped on ?cmd=mirrors.
#   SURGEFTP_MODE=patched   : same page, the stored values are HTML-escaped.
#   SURGEFTP_MODE=noauth    : the administration answers without the surgeftp realm (another product).
# The page needs HTTP Basic authentication; the anonymous account is accepted like in a default install.
import base64
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SURGEFTP_MODE", "patched")
MIRRORS = []
PATH = "/cgi/surgeftpmgr.cgi"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        if self.headers.get("Authorization") == "Basic " + base64.b64encode(b"anonymous:anonymous").decode():
            return True
        realm = "surgeftp" if MODE != "noauth" else "router"
        self._send(401, "Unauthorized", extra={"WWW-Authenticate": 'Basic realm="%s"' % realm})
        return False

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != PATH:
            return self._send(404, "Not found")
        if not self._auth():
            return
        if parse_qs(u.query).get("cmd") == ["mirrors"]:
            rows = "".join("<tr><td>%s</td><td>%s</td></tr>" % (m[0], m[1]) for m in MIRRORS)
            return self._send(200, "<html><body><h1>Mirrors</h1><table>%s</table></body></html>" % rows)
        self._send(200, "<html><body><h1>SurgeFTP</h1></body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if urlsplit(self.path).path != PATH:
            return self._send(404, "Not found")
        if not self._auth():
            return
        if "cmd_mirror_save.x" in form:
            lcl = form.get("lcl", [""])[0]
            host = form.get("remote_host", [""])[0]
            if MODE == "patched":
                lcl, host = html.escape(lcl), html.escape(host)
            MIRRORS.append((lcl, host))
            return self._send(200, "<html><body><h1>Mirror settings </h1></body></html>")
        self._send(200, "<html><body>ok</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
