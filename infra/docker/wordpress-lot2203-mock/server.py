#!/usr/bin/env python3
"""Lot 2203: four WordPress themes announced by their style.css, and the CBX Poll plugin."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# <state>-<product>: state is vuln | patched | other (another product) | nopoll (CBX Poll without any poll)
STATE, _, PRODUCT = os.environ.get("LOT2203_MODE", "patched-").partition("-")

# product: (theme directory, Theme Name, Author, vulnerable, newer)
THEMES = {
    "pimp": ("pimp", "PIMP", "ThemeTon", "1.7", "1.8"),
    "umberto": ("umberto", "Umberto", "AncoraThemes", "1.2.8", "1.2.9"),
    "pressgrid": ("press-grid", "PressGrid", "ThemeTon", "1.3.1", "1.3.2"),
    "nrgbusiness": ("nrgbusiness", "The Business", "ThemeTon", "1.6.1", "1.6.2"),
}
NONCE = "0123456789"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT in THEMES:
            slug, name, author, old, new = THEMES[PRODUCT]
            if self.path == "/wp-content/themes/%s/style.css" % slug:
                if STATE == "other":
                    name += " Child"
                version = new if STATE == "patched" else old
                return self._send(200, "/*\r\nTheme Name: %s\r\nAuthor: %s\r\nVersion: %s\r\n*/\r\n" % (name, author, version), "text/css")
        elif PRODUCT == "cbx":
            if self.path == "/wp-content/plugins/cbxpoll/readme.txt":
                title = "CB Currency" if STATE == "other" else "CBX Poll"
                version = "2.0.6" if STATE == "patched" else "2.0.5"
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
            if self.path == "/?sitemap=posts&sitemap-subtype=cbxpoll&paged=1" and STATE in ("vuln", "patched"):
                return self._send(200, "<urlset><url><loc>http://lab.invalid/?cbxpoll=lab-poll</loc></url></urlset>", "application/xml")
            if self.path == "/?cbxpoll=lab-poll" and STATE in ("vuln", "patched"):
                return self._send(200, '<button class="button primary cbxpoll_vote_btn" data-post-id="5"  data-security="%s">Vote</button>' % NONCE)
            if self.path == "/":
                return self._send(200, "<html>home</html>")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        field = lambda k: form.get(k, [""])[0]
        if PRODUCT != "cbx" or self.path != "/wp-admin/admin-ajax.php" or field("action") != "cbxpoll_user_vote":
            return self._send(400, "0", "text/plain")
        if field("nonce") != NONCE:
            return self._send(403, "-1", "text/plain")
        answer = base64.b64decode(field("user_answer"))
        if STATE == "vuln" and answer == b'O:8:"stdClass":0:{}':
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        self._send(200, '{"error":1,"text":"Sorry, you can not vote. Poll has already expired."}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
