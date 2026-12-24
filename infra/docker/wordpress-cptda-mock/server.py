#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve
import json

# vuln: release 2.7.1 (message passed through the_content). No fixed release exists on wordpress.org;
# patched: a later build that strips shortcodes from message.
VULN = os.environ.get("CPTDA_MODE", "patched") == "vuln"
BLOCKED = os.environ.get("CPTDA_BLOCK") == "1"  # REST closed, readme served
PLAIN = os.environ.get("CPTDA_PLAIN") == "1"  # permalinks off: only ?rest_route
OTHER = os.environ.get("CPTDA_OTHER") == "1"
CATCHALL = os.environ.get("CPTDA_CATCHALL") == "1"  # echoes every request back
ROUTE = "/custom_post_type_date_archives/v1/post/recent-posts"


def render(message):
    m = re.match(r'\[audio mp3="([^"]+)"\]$', message)
    if VULN and m:
        return '<audio class="wp-audio-shortcode" controls="controls"><a href="%s">%s</a></audio>\n' % (m[1], m[1])
    return "<p>%s</p>\n" % message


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

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if CATCHALL:
            return self._send(200, json.dumps({"rendered": "wp-audio-shortcode " + unquote(self.path)}), "application/json")
        if not OTHER and url.path == "/wp-content/plugins/custom-post-type-date-archives/readme.txt":
            ver = "2.7.1" if VULN else "2.7.2"
            return self._send(200, "=== Custom Post Type Date Archives ===\nStable tag: %s\n" % ver, "text/plain")
        rest = q.get("rest_route") == ROUTE or (not PLAIN and url.path == "/wp-json" + ROUTE)
        if rest and not OTHER and not BLOCKED:
            msg = q.get("message", "")
            if not VULN:
                msg = re.sub(r"\[audio[^\]]*\]", "", msg)
            return self._send(200, json.dumps({"posts": [], "rendered": render(msg) if msg else ""}), "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
