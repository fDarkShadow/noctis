#!/usr/bin/env python3
"""wpForo Forum restricted topic exposure mock (CVE-2024-43289).

WPFORO_MODE  vuln      2.3.4: the topic summary action accepts any topic id
             patched   2.3.5: the action refuses a topic the visitor cannot read
             noforum   2.3.4 whose forum page is not at a known address (version only)
             catchall  answers success to every action request, whatever the topic id
             other     another plugin serving the same paths
WP_PREFIX    directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPFORO_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
NONCE = "0a1b2c3d4e"
VERSION = "2.3.5" if MODE in ("patched", "catchall") else "2.3.4"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/wp-content/plugins/wpforo/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else "wpForo Forum"
            self._send(200, f"=== {title} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n")
        elif path == PREFIX + "/community/" and MODE != "noforum":
            host = (self.headers.get("Host") or "").replace("/", "")
            scheme = "https" if hasattr(self.connection, "cipher") else "http"
            url = f"{scheme}://{host}{PREFIX}/wp-admin/admin-ajax.php".replace("/", "\\/")
            self._send(200, '<script>var wpforo = {"ajax_url":"' + url + '","nonces":{"wpforo_get_topic_head_more_info":"' + NONCE + '"}};</script>', "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if self.path.split("?", 1)[0] != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        topic = form.get("topicid", [""])[0]
        if MODE == "catchall":
            return self._send(200, '{"success":true,"data":{"html":""}}', "application/json")
        if form.get("action", [""])[0] != "wpforo_get_topic_head_more_info" or MODE == "other":
            return self._send(400, "0")
        if form.get("_wpfnonce", [""])[0] != NONCE:
            return self._send(403, "-1")
        host = self.headers.get("Host") or ""
        if not (self.headers.get("Referer") or "").startswith((f"http://{host}{PREFIX}/", f"https://{host}{PREFIX}/")):
            return self._send(200, "Error 2253 | Please contact the forum administrator.")
        if topic not in ("", "0") and MODE != "patched":
            return self._send(200, '{"success":true,"data":{"html":""}}', "application/json")
        self._send(200, '{"success":false}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
