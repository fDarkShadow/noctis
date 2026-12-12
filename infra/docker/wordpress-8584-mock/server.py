#!/usr/bin/env python3
"""WordPress Spider Video Player settings XML reflected XSS mock (CVE-2014-8584).

SVP8584_MODE:
  vuln     admin-ajax.php?action=spiderVeideoPlayersettingsxml prints s_v_player_id raw
  patched  the value is HTML-encoded
  echo     honeypot without the plugin: every path prints its decoded query string raw
SVP8584_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SVP8584_MODE", "patched")
DIR = os.environ.get("SVP8584_DIR", "")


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
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == DIR + "/wp-admin/admin-ajax.php":
            q = parse_qs(parts.query)
            if q.get("action") != ["spiderVeideoPlayersettingsxml"]:
                self._send(200, "0")
                return
            pid = q.get("s_v_player_id", [""])[0]
            if MODE != "vuln":
                pid = html.escape(pid)
            self._send(200, '<?xml version="1.0" encoding="utf-8"?><settings playlistBtnHint="Playlist" '
                            'playerId="%s"></settings>' % pid, "text/xml")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
