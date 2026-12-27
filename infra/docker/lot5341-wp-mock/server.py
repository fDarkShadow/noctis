#!/usr/bin/env python3
"""WordPress mock for the lot 5341 access-control feeds (CVE-2024-13231, 1324, 13307, 13316, 13364).

LOT_PRODUCT  uber | qqworld | scratch | reales | raptive | other
LOT_MODE     vuln | patched (set by the image)
LOT_VERSION  version announced by the readme / style.css (default: the last affected or the fixed one)
LOT_PREFIX   directory WordPress lives under (default "")
LOT_ACTIVE   "0": files are served but the plugin does not run (version fallback)
LOT_PLAIN   "1": no pretty permalinks, /wp-json/ answers the home page
LOT_SIBLING "1": another plugin of the Scratch & Win vendor answers the same handler
LOT_CATCHALL "1": every request gets the same page holding the markers (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "other")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PREFIX = os.environ.get("LOT_PREFIX", "")
ACTIVE = os.environ.get("LOT_ACTIVE", "1") == "1"
CATCHALL = os.environ.get("LOT_CATCHALL", "") == "1"
PLAIN = os.environ.get("LOT_PLAIN", "") == "1"
SIBLING = os.environ.get("LOT_SIBLING", "") == "1"
# product: (readme/style path, title, affected version, fixed version)
FILES = {
    "uber": ("/wp-content/plugins/uber-grid/readme.txt", "WordPress Portfolio Builder - Portfolio Gallery", "1.1.7", "1.2.0"),
    "qqworld": ("/wp-content/plugins/qqworld-auto-save-images/readme.txt", "QQWorld Auto Save Images", "1.9.8", "1.9.9"),
    "scratch": ("/wp-content/plugins/scratch-win-giveaways-for-website-facebook/readme.txt",
                "Scratch & Win - Giveaways and Contests", "2.8.0", "2.9.0"),
    "reales": ("/wp-content/themes/reales/style.css", "Reales WP", "2.1.2", "2.1.3"),
    "raptive": ("/wp-content/plugins/adthrive-ads/readme.txt", "Raptive Ads", "3.6.3", "3.7.1"),
}
MISSING_ID = '<div class="wp-die-message">"id" parameter is required to be not negative integer</div>'
NO_USER = '{"error":1,"msg":"No User Exist"}'
HOME = "<!DOCTYPE html><html><head><title>Blog</title></head><body>Hello world</body></html>"
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}'
ROUTES = ('{"namespace":"adthrive-ads\\/v1","routes":{"\\/adthrive-ads\\/v1":{},'
          '"\\/adthrive-ads\\/v1\\/reset\\/cls":{"methods":["GET"]}}}')


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, form):
        if CATCHALL:
            return self._send(200, MISSING_ID + NO_USER + ROUTES)
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path, query = url.path[len(PREFIX):], parse_qs(url.query)
        info = FILES.get(PRODUCT)
        if info and path == info[0]:
            version = os.environ.get("LOT_VERSION", info[2] if VULN else info[3])
            if PRODUCT == "reales":
                return self._send(200, f"/*\nTheme Name: {info[1]}\nVersion: {version}\n*/\n", "text/css")
            return self._send(200, f"=== {info[1]} ===\nStable tag: {version}\n", "text/plain")
        running = VULN and ACTIVE
        if PRODUCT == "uber" and running and path == "/wp-admin/admin-post.php" and query.get("task") == ["portfolio_video"]:
            return self._send(500, MISSING_ID)
        if PRODUCT == "uber" and path == "/wp-admin/admin-post.php":
            return self._send(200, "")
        if path == "/wp-admin/admin-ajax.php":
            action = form.get("action", [""])[0]
            if PRODUCT == "qqworld" and ACTIVE and action == "save_remote_images-get-auto-saved-results":
                # A fixed build would refuse the anonymous call.
                return self._send(200, "") if VULN else self._send(400, "0")
            return self._send(400, "0")
        if (SIBLING or (PRODUCT == "scratch" and running)) and self.command == "POST" and "verify_user" in form \
                and re.search("(?<=.)Appsmav", self.headers.get("User-Agent", "")):
            return self._send(200, NO_USER, "application/json; charset=UTF-8")
        if PLAIN and path.startswith("/wp-json/"):
            return self._send(200, HOME)
        rest = query.get("rest_route", [""])[0] or (path[len("/wp-json"):] if path.startswith("/wp-json/") else "")
        if rest:
            if PRODUCT == "raptive" and running and rest == "/adthrive-ads/v1":
                return self._send(200, ROUTES, "application/json")
            return self._send(404, NO_ROUTE, "application/json")
        if path == "/":
            return self._send(200, HOME)
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self._handle(parse_qs(body))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
