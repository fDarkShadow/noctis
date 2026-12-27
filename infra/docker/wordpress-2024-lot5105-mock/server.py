#!/usr/bin/env python3
"""Shared mock of the lot 5105 WordPress plugins. LOT5105_MODE=vuln serves the affected readme files and reflects
video_url raw; anything else serves later readme versions and escapes it. LOT5105_SARAGNA=inactive answers the AJAX
action like WordPress does for an unknown action; =echo is a catch-all that reflects without the plugin markup."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5105_MODE", "patched") == "vuln"
SARAGNA = os.environ.get("LOT5105_SARAGNA", "active")

# slug: (readme title, contributor, affected Stable tag, later Stable tag)
PLUGINS = {
    "jigoshop-store-toolkit": ("Jigoshop - Store Toolkit", "visser", "1.4.0", "1.4.1"),
    "hq60-fidelity-card": ("HQ60 Fidelity Card", "tresrl", "1.8", "1.9"),
    "user-password-reset": ("User Password Reset", "techdabang", "5.2.1", "5.3.0"),
    "twitter-real-time-search-scrolling": ("Twitter real time search scrolling", "gopiplus", "7.0", "7.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        for slug, (title, contributor, old, new) in PLUGINS.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "=== %s ===\r\nContributors: %s\r\nStable tag: %s\r\n"
                                  % (title, contributor, old if VULN else new), "text/plain")
        query = parse_qs(url.query)
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["sssw_inline_twit_video_popup"]:
            if SARAGNA == "inactive":
                return self._send(400, "0")
            # WordPress adds slashes to the request superglobals
            value = query.get("video_url", [""])[0].replace('"', '\\"')
            if SARAGNA == "echo":
                return self._send(200, "You asked for " + value)
            if not VULN:
                value = html.escape(value)
            return self._send(200, '<div class="svc_tweet_conatiner"><video><source src="%s" type="video/mp4">'
                              '</video></div>' % value)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
