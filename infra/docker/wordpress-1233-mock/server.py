#!/usr/bin/env python3
"""Text to Speech for WP (AI Voices by Mementor) readme mock: vuln 1.9.8, patched 1.9.9, other = a different plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TTS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        title = "Text to Speech for WP (AI Voices by Mementor)"
        if MODE == "other":
            title = "Some Other Plugin"
        version = "1.9.9" if MODE == "patched" else "1.9.8"
        if self.path == "/wp-content/plugins/text-to-speech-tts/readme.txt":
            notes = version
            intro = ""
            if MODE == "lag":
                # Stable tag left behind the changelog, with non-ASCII text before it.
                notes, intro = "1.9.9", "\u00e9\u201c\u2b50 " * 40 + "\n"
            self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n\n%s== Changelog ==\n\n= %s =\n* Release\n" % (title, version, intro, notes), "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
