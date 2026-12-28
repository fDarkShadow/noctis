#!/usr/bin/env python3
"""WordPress mock for lot 6069: Send to a Friend page and Tab My Content AJAX lookup, plus their readme files."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "": the real product; "subdir": installed under /blog; "escaped": the affected release but the value is escaped;
# "other": another product answering the same paths; "catchall": one page for every path, echoing the request
VARIANT = os.environ.get("MOCK_VARIANT", "")

# title, readme file, vulnerable release, fixed (or later) release
READMES = {
    "send-booking-invites-to-friends": ("Send to a Friend Addon", "readme.txt", "1.4.1", "1.4.2"),
    "tab-my-content": ("Tab My Content", "README.txt", "1.0.0", "1.0.2"),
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
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, "<html><body>You asked for %s</body></html>" % unquote(self.path))
        root = "/blog" if VARIANT == "subdir" else ""
        if not url.path.startswith(root + "/"):
            return self._send(404, "Not found")
        path = url.path[len(root):]
        escape = not VULN_MODE or VARIANT == "escaped"
        title, readme, vuln, fixed = READMES[PRODUCT]
        if PRODUCT == "send-booking-invites-to-friends" and path == "/send-booking-to-friend/" and VARIANT != "other":
            # WordPress adds slashes to $_GET
            value = query.get("order_id", [""])[0].replace('"', '\\"')
            if escape:
                value = html.escape(value)
            return self._send(200, '<input type="button" id="send_friend" value="SEND TO A FRIEND" '
                                   'onclick="bkap_send_email(%s)&#8221; />' % value)
        if PRODUCT == "tab-my-content" and path == "/wp-admin/admin-ajax.php":
            if query.get("action") != ["tabmc_lookup"] or VARIANT == "other" or not VULN_MODE:
                return self._send(400, "0")
            callback = query.get("callback", [""])[0]
            if escape:
                callback = html.escape(callback)
            return self._send(200, "%s([])" % callback)
        if path != "/wp-content/plugins/%s/%s" % (PRODUCT, readme):
            return self._send(404, "Not found")
        version = vuln if VULN_MODE else fixed
        if VARIANT == "other":
            title = "Some Other Plugin"
        stable = "trunk" if PRODUCT == "send-booking-invites-to-friends" else version
        return self._send(200, "=== %s ===\nStable tag: %s\n\nMock.\n\n== Changelog ==\n\n= %s =\n* Release.\n"
                          % (title, stable, version), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
