#!/usr/bin/env python3
"""Social Share And Social Locker (CVE-2025-31902) and Team Rosters (CVE-2025-31905) reflected XSS mock."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("XSS_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "arsocial")
# "" (the product), "static" (readme only: no working entry point), "other" (another plugin)
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

READMES = {
    "arsocial": ("social-share-and-social-locker-arsocial", "Social Share And Social Locker - ARSocial", "1.4.1", "1.4.2"),
    "rosters": ("team-rosters", "Team Rosters", "4.7", "4.8.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        slug, title, old, new = READMES[PRODUCT]
        if url.path == f"{PREFIX}/wp-content/plugins/{slug}/readme.txt":
            if VARIANT == "other":
                title = "Some Gallery"
            version = os.environ.get("MOCK_VERSION") or (old if VULN else new)
            self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
            return
        if PRODUCT != "rosters" or VARIANT == "static" or url.path != f"{PREFIX}/":
            self._send(404, "Not found")
            return
        query = parse_qs(url.query)
        if query.get("sitemap-subtype") == ["mstw_tr_player"]:
            self._send(200, "<urlset><url><loc>http://lab.test%s/?mstw_tr_player=john-doe</loc></url></urlset>" % PREFIX,
                       "application/xml")
        elif query.get("mstw_tr_player") == ["john-doe"]:
            raw = query.get("roster_type", [""])[0]
            # 4.7 and 4.8 write the value as WordPress received it (backslashed quote); 4.8.1 runs it through esc_url
            if VULN:
                value = raw.replace('"', '\\"')
            else:
                value = "".join(c for c in raw if c not in '"<>\\')
            action = f"http://lab.test{PREFIX}/player/john-doe/?roster_type={value}&team=hawks"
            self._send(200, "<html><body>\n"
                       f'\t<!--<form id="single-player-profile" method="POST" action= "{html.escape(action)}">-->\n'
                       f'\t<form id="single-player-profile" method="POST" action= "{action}">\n'
                       "</form></body></html>")
        else:
            self._send(200, "<html><body>Home</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        action = form.get("action", [""])[0]
        if (PRODUCT == "arsocial" and VULN and VARIANT != "static"
                and urlsplit(self.path).path == f"{PREFIX}/wp-admin/admin-ajax.php"
                and action == "ars_lite_update_static_share_counter"):
            self._send(200, "success~%s~1" % form.get("network", [""])[0])
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
