#!/usr/bin/env python3
"""WP Photo Album Plus album preview AJAX action (CVE-2024-4037).

WPPA_MODE=vuln renders the caption shortcode that follows the album shortcode, as 8.7.02.003 does; patched answers
"No rights (d)", as 8.7.02.004 does. WPPA_SCENARIO: blocked (admin-ajax refused), inactive (WordPress answers "0"),
echo (every request is repeated in the reply).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WPPA_MODE", "patched") == "vuln"
SCENARIO = os.environ.get("WPPA_SCENARIO", "")
VERSION = "8.7.02.003" if VULN else "8.7.02.004"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if SCENARIO == "echo":
            self._send(200, "<p>You asked for " + unquote(self.path) + "</p>")
        elif url.path == "/":
            self._send(200, '<html><script>var wppaVersion="' + VERSION + '",x=0;</script></html>')
        elif url.path == "/wp-content/plugins/wp-photo-album-plus/readme.txt":
            self._send(200, "=== WP Photo Album Plus ===\nStable tag: 8.7.01.003\n", "text/plain")
        elif url.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif SCENARIO == "blocked":
            self._send(403, "Forbidden")
        elif SCENARIO == "inactive":
            self._send(400, "0")
        elif not VULN:
            self._send(200, "No rights (d) ")
        else:
            query = parse_qs(url.query)
            shortcode = query.get("wppa-shortcode", [""])[0]
            m = re.search(r"\[caption width=99 caption=([a-z0-9]+)\]([a-z0-9]+)\[/caption\]", shortcode)
            if query.get("wppa-action") != ["getshortcodedrendered"] or not shortcode.startswith("[wppa ") or not m:
                self._send(200, "Shortcode check failure")
            else:
                self._send(200, '<div class="wppa-preview-caption">preview</div>' + m.group(2) + m.group(1) + "</div>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
