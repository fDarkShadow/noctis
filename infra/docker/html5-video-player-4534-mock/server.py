#!/usr/bin/env python3
"""HTML5 Video Player autoplay.php theme XSS mock (CVE-2014-4534).

H5V4534_MODE:
  vuln     <dir>/wp-content/plugins/html5-video-player-with-playlist/videoplayer/autoplay.php prints the theme parameter unencoded
  patched  theme is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no player title text)
H5V4534_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("H5V4534_MODE", "patched")
DIR = os.environ.get("H5V4534_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/wp-content/plugins/html5-video-player-with-playlist/videoplayer/autoplay.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        search = params.get("theme", "")
        if MODE != "vuln":
            search = html.escape(search)
        self._send(200, "<html><head><title>Player</title></head><body><h1>HTML5 VIDEO PLAYER</h1>"
                        '<div class="player" data-theme="%s"></div></body></html>' % search)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
