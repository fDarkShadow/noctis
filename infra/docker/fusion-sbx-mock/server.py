#!/usr/bin/env python3
"""Fusion SBX 1.2 shoutbox admin panel mock — CVE-2005-1596.

admin/index.php calls extract() on the request, so a client-supplied
`is_logged=1` overwrites the login flag and the settings panel is served
without the admin password.

vuln    : POST /admin/index.php with is_logged=1 → settings panel (lists the
          board's data files data/data.db + data/ipban.db); anything else →
          login form.
patched : is_logged from the request is ignored → login form every time.
noauth  : settings panel served to everyone (no password set at all) — not
          this bypass; the feed's control request must classify it apart.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("FUSIONSBX_MODE", "patched")

LOGIN = (
    "<html><head><title>Fusion SBX - Admin</title></head><body>"
    "<h3>Fusion SBX administration</h3>"
    "<form method=\"post\" action=\"index.php\">Password: "
    "<input type=\"password\" name=\"pass\"/>"
    "<input type=\"submit\" value=\"Login\"/></form>"
    "<p>Powered by Fusion SBX 1.2</p></body></html>"
)

PANEL = (
    "<html><head><title>Fusion SBX - Admin</title></head><body>"
    "<h3>Fusion SBX settings</h3>"
    "<form method=\"post\" action=\"index.php\">"
    "<input type=\"hidden\" name=\"is_logged\" value=\"1\"/>"
    "Messages file: <input name=\"datafile\" value=\"data/data.db\"/><br/>"
    "Banned IPs file: <input name=\"ipbanfile\" value=\"data/ipban.db\"/><br/>"
    "Max name length: <input name=\"maxname2\" value=\"15\"/><br/>"
    "<input type=\"submit\" name=\"save\" value=\"Save settings\"/></form>"
    "<p>Powered by Fusion SBX 1.2</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _admin(self, params):
        if MODE == "noauth":
            return PANEL
        if MODE == "vuln" and params.get("is_logged", [""])[0] not in ("", "0"):
            return PANEL
        return LOGIN

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/admin/index.php":
            self._send(200, self._admin(parse_qs(query)))
        elif path in ("/", "/index.php"):
            self._send(200, "<html><body><h2>Shoutbox</h2>"
                            "<p>Powered by Fusion SBX 1.2</p></body></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path, _, query = self.path.partition("?")
        length = int(self.headers.get("Content-Length") or 0)
        form = self.rfile.read(length).decode("latin-1") if length else ""
        if path == "/admin/index.php":
            params = parse_qs(query)
            params.update(parse_qs(form))
            self._send(200, self._admin(params))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
