#!/usr/bin/env python3
"""WordPress mock for five plugin XSS tests (MOCK_PRODUCT picks the plugin).

vuln mode: affected readme.txt and, for two plugins, the raw reflection observed on the
real plugin. patched mode: a fixed readme and an escaped reflection.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "lightview-plus")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug -> (title, Stable tag of the affected release, its changelog, patched Stable tag)
PLUGINS = {
    "lightview-plus": ("Lightview Plus", "3.1.3", ["3.1.3", "3.1.2"], "3.1.4"),
    "custom-top-bar": ("Custom top bar", "5.5", [], "2.1"),
    "wpeventticketing": ("WP Event Ticketing", "1.3.4", ["1.3.4", "1.3.3"], "1.3.5"),
    "ddirections": ("Driving Directions", "1.4.4", ["1.4.5", "1.4.4"], "1.4.6"),
    "featured-posts-grid": ("Featured Posts Grid", "1.7", ["1.7", "1.6"], "1.8"),
}


def readme():
    title, stable, log, fixed = PLUGINS[PRODUCT]
    if os.environ.get("MOCK_OTHER_PRODUCT"):
        title = "Another Plugin"
    if not VULN:
        stable = fixed
        log = [fixed] + log if log else []
    lines = ["=== %s ===" % title, "Contributors: someone", "Stable tag: %s" % stable, "", "== Changelog ==", ""]
    for version in log:
        lines += ["= %s =" % version, "* change", ""]
    return "\r\n".join(lines)


def field(query, name):
    # WordPress adds slashes to request values
    value = query.get(name, [""])[0].replace("\\", "\\\\").replace('"', '\\"')
    return value if VULN else html.escape(value)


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
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        if os.environ.get("MOCK_CATCH_ALL"):
            return self._send(200, "<html><body>Welcome</body></html>")
        if path == PREFIX + "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(200, readme(), "text/plain")
        if path != PREFIX + "/":
            return self._send(404, "Not found")
        page = "<p>WordPress</p>"
        shown = not os.environ.get("MOCK_NO_PAGE")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            found = '[{"id":7}]' if shown and PRODUCT == "wpeventticketing" else "[]"
            return self._send(200, found, "application/json")
        if shown and PRODUCT == "wpeventticketing" and query.get("page_id") == ["7"]:
            page = ('<div id="eventTicketing"><form action="" method="post"><ul class="ticketPurchaseInfo"><li>'
                    '<input name="packagePurchaseName" size="35" value="%s"></li></ul></form></div>'
                    % field(query, "packagePurchaseName"))
        if shown and PRODUCT == "ddirections":
            page += ('<aside class="widget-area"><form method="post" action=""><input type="text" '
                     'id="ddirections_widget_address" name="ddirections_widget_address" value="%s"></input></form></aside>'
                     % field(query, "ddirections_widget_address"))
        self._send(200, "<html><body>%s</body></html>" % page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
