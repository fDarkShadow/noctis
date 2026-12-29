#!/usr/bin/env python3
"""Readmes of five WordPress plugins, the OPSI order tracking handler and the push notification AJAX handler."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln | patched | other (readmes of something else) | broken (old releases, every order query fails)
MODE = os.environ.get("LOT6292_MODE") or os.environ.get("LOT6292_BASE", "patched")
# slug: (title, affected version, fixed version, readme has a numeric stable tag)
PLUGINS = {
    "ksher-payment": ("Ksher", "1.1.2", "1.1.3", True),
    "woo-ups-pickup": ("OPSI Israel Domestic Shipments", "2.9.1.2", "2.9.3", True),
    "push-notification-for-post-and-buddypress": ("Push Notification for Post and BuddyPress", "2.11", "2.12", True),
    "delele-all": ("Delete All Posts", "1.1.1", "1.1.2", True),
    "wordpress-dashboard-twitter": ("WordPress Dashboard Tweeter", "1.3.2", "1.3.3", False),
}
# Error page of a Hebrew site: only the markup is in English.
CRITICAL = ('<title>WordPress</title><body id="error-page"><div class="wp-die-message">'
            '<p>\u05d0\u05d9\u05e8\u05e2\u05d4 \u05e9\u05d2\u05d9\u05d0\u05d4.</p></div></body>')
SETTINGS = ('{"apiKey":false,"authDomain":false,"databaseURL":false,"projectId":false,'
            '"storageBucket":false,"messagingSenderId":false,"appId":false,"publicKey":false}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/" and "orderid" in query:
            if MODE == "broken" or (MODE == "vuln" and "trackingid" in query and "status" in query):
                return self._send(500, CRITICAL)
        if url.path == "/":
            return self._send(200, '<html><head><meta name="generator" content="WordPress 6.8" /></head></html>')
        for slug, (title, old, new, tagged) in PLUGINS.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                if MODE == "other":
                    title = "Another Plugin"
                version = new if MODE == "patched" else old
                tag = version if tagged else "trunk"
                return self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Change.\n"
                                  % (title, tag, version), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if (urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and form.get("action") == ["icpushcallback"]
                and form.get("pushtype") == ["icfirebasecred"] and MODE != "other"):
            if MODE == "patched":
                return self._send(200, "Security validation failed.")
            return self._send(200, SETTINGS)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
