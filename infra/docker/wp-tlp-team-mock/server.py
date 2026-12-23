#!/usr/bin/env python3
"""Mock of WordPress with the Team plugin (CVE-2025-14124). Modes: vuln (5.0.9, team on /team/), readme
(5.0.9, no team page), patched (5.0.11), other (another plugin), libs (only a bundled library), bare (no page links the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("TLP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        ver = "5.0.11" if MODE == "patched" else "5.0.9"
        slug = "other-team" if MODE == "other" else "tlp-team"
        css = f"/wp-content/plugins/{slug}/assets/css/tlpteam.css?ver={ver}"
        if MODE == "libs":
            css = f"/wp-content/plugins/{slug}/assets/vendor/swiper/swiper.min.css?ver=3.4.2"
        link = f"<link rel='stylesheet' href='{css}'>" if MODE != "bare" else ""
        if path == "/":
            return self._send(200, f"<html><head></head><body><a href='/team/'>Team</a></body></html>" if MODE not in ("readme", "bare") else f"<html><head>{link}</head></html>", "text/html")
        if path == "/team/" and MODE in ("vuln", "patched"):
            return self._send(200, f"<html><head>{link}</head><body><div class='rt-team-container' data-sc-id='6'></div>"
                              '<script>var ttp = {"ajaxurl":"x","nonceID":"tlp_nonce","nonce":"a9fa296321"};</script></body></html>', "text/html")
        if path == f"/wp-content/plugins/{slug}/README.txt" and MODE not in ("libs",):
            return self._send(200, f"=== Team - Team Members Showcase Plugin ===\nStable tag: {ver}\n", "text/plain")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        term = parse_qs(raw).get("search", [""])[0]
        if self.path == "/wp-admin/admin-ajax.php" and MODE == "vuln" and "OR 1=1" in term:
            return self._send(200, '{"error":false,"msg":null,"data":"<div class=\\"rt-grid-item\\">m</div>","paged":1,"total_pages":1}')
        self._send(200, '{"error":false,"msg":"No more member to load","data":"<p>No more member to load</p>","paged":1,"total_pages":0}')

if __name__ == "__main__":
    serve(Handler, HTTPServer)
