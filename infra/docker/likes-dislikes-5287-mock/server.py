#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("LD5287_MODE", "patched")  # vuln | patched | other | blocked
DIR = os.environ.get("LD5287_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "other" or self.path != DIR + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found", "text/plain")
        elif MODE == "blocked" or form.get("action") != ["my_likes_dislikes_action"]:
            self._send(403, "Forbidden", "text/plain")
        elif MODE == "vuln" and form.get("post", [""])[0].startswith("-1 UNION SELECT 7919*31 "):
            self._send(200, '{"like":"245489","dislike":"245489"}', "text/html")
        else:
            # A prepared query casts the parameter to an integer and counts no likes.
            self._send(200, '{"like":"0","dislike":"0"}', "text/html")

    def do_GET(self):
        # No fixed release exists: the patched and blocked hosts stand for a later, repaired build.
        if MODE != "other" and self.path == DIR + "/wp-content/plugins/inprosysmedia-likes-dislikes-post/readme.txt":
            tag = "1.0.1" if MODE == "patched" else "1.0.0"
            self._send(200, "=== inprosysmedia-likes-dislikes-post ===\nStable tag: %s\n" % tag, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
