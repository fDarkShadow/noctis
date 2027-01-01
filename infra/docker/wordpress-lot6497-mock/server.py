#!/usr/bin/env python3
"""WordPress plugins of lot 6497, one per container (LOT6497_APP), after their real code.

LOT6497_APP: acf | jobboard | review-manager | viral-loops | adverts | none
LOT6497_MODE (vuln | patched), LOT6497_VARIANT:
  ""         default
  nodata400     review-manager: 2.7+ code, answers 400 "No reviews provided" to the accepted call
  unconfigured  review-manager: 3.0.x without a key, refuses the call (403)
  empty      viral-loops: no saved campaign (the route returns false)
  catchall   every admin-ajax.php POST answers "10"
  libs       adverts: another plugin's readme at the same address
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT6497_APP", "none")
VULN = os.environ.get("LOT6497_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6497_VARIANT", "")

# app: (plugin folder, readme file, readme title, vulnerable tag, fixed tag)
READMES = {
    "acf": ("acf-city-selector", "readme.txt", "ACF City Selector", "1.19.0", "1.20.0"),
    "jobboard": ("job-board-light", "readme.txt", "JobBoard Job listing plugin", "1.2.8", "1.2.9"),
    "review-manager": ("review-manager", "readme.txt", "Review Manager", "3.0.3", "3.0.4"),
    "viral-loops": ("viral-loops-wp-integration", "README.txt", "Viral Loops WP Integration", "3.8.1", "3.8.2"),
    "adverts": ("adverts-click-tracker", "readme.txt",
                "Wordpress Adverts Plugin - Adverts Click Tracker", "trunk", "1.5"),
}
CAMPAIGNS = [{"campaignId": "abc123", "campaignTitle": "Summer \U0001F389", "campaignType": "Sweepstakes",
              "campaignToken": "mock-token-1234", "active": "true", "url": "https://example.invalid/"}]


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
        if APP in READMES:
            folder, name, title, old, new = READMES[APP]
            if url.path == "/wp-content/plugins/%s/%s" % (folder, name):
                if VARIANT == "libs":
                    title = "Another Plugin"
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if VULN else new),
                                  "text/plain")
        if APP == "viral-loops" and parse_qs(url.query).get("rest_route") == ["/vl-routes/campaigns"]:
            if not VULN:
                return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
            body = "false" if VARIANT == "empty" else json.dumps(CAMPAIGNS).replace("/", "\\/")
            return self._send(200, body, "application/json")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if VARIANT == "catchall":
            return self._send(200, "10")
        if APP == "review-manager" and form.get("action") == ["api-custom-review"]:
            if not VULN:
                return self._send(403, '{"success":false,"data":{"message":"Unauthorized"}}', "application/json")
            if VARIANT == "unconfigured":
                return self._send(403, '{"success":false,"data":{"message":"Unauthorized"}}', "application/json")
            if form.get("RM_SSL", [""])[0]:
                if VARIANT == "nodata400":
                    return self._send(400, '{"success":false,"data":{"message":"No reviews provided"}}',
                                      "application/json")
                return self._send(200, '<br />\n<b>Warning</b>:  Undefined array key "reviews"<br />\n10')
            return self._send(301, "")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
