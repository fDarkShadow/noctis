#!/usr/bin/env python3
"""WordPress plugin PHP files requested directly (CVE-2024-51781, CVE-2024-51783).

WDE_PRODUCT picks the plugin, WDE_PREFIX the WordPress sub-directory. The patched mode escapes
the parameter. WDE_CATCH_ALL=1 is another server that echoes the decoded query on every path.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("WDE_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WDE_PRODUCT", "")
PREFIX = os.environ.get("WDE_PREFIX", "")
CATCH_ALL = os.environ.get("WDE_CATCH_ALL") == "1"

FIREWORK = "/wp-content/plugins/firework-videos/includes/admin/views/_wizard-embed_feed.php"
POSTAGAIN = "/wp-content/plugins/forms-3rdparty-post-again/test-plain-response.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        params = dict(parse_qsl(url.query))
        if CATCH_ALL:
            self._send(200, "<html><body>You asked for " + unquote_plus(url.query) + "</body></html>")
            return
        clean = (lambda v: v) if VULN_MODE else html.escape
        if PRODUCT == "firework-videos" and url.path == PREFIX + FIREWORK and "feed_id" in params:
            # The real view dies on its first WordPress call, after the input tag.
            self._send(500, '<input type="hidden" value="' + clean(params["feed_id"])
                       + '" class="js-wizard-input" name="wizard[feed_id]" />\n<h2>\n    ')
        elif PRODUCT == "forms-3rdparty-post-again" and url.path == PREFIX + POSTAGAIN:
            self._send(200, "   \n" + "".join(f"  {k} = {clean(v)}; " for k, v in params.items()))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
