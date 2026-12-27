#!/usr/bin/env python3
"""WordPress with the plugins of CVE-2024-34438, -34442, -34549, -34550 and -34556.

LOT_MODE=vuln serves the affected releases, anything else the fixed ones.
LOT_PREFIX moves WordPress under a subdirectory. LOT_DATA=0 removes the unpublished job listing and the log file.
LOT_OTHER=1 makes every plugin readme belong to another plugin. LOT_CATCHALL=1 answers every unknown GET with a page.
"""
import datetime
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PREFIX = os.environ.get("LOT_PREFIX", "")
DATA = os.environ.get("LOT_DATA", "1") == "1"
OTHER = os.environ.get("LOT_OTHER", "0") == "1"
CATCHALL = os.environ.get("LOT_CATCHALL", "0") == "1"

BARCODE = "barcode-scanner-lite-pos-to-manage-products-inventory-and-orders"
# slug: (title, contributors, affected release, fixed release, readme file)
PLUGINS = {
    "shared-files": ("Shared Files – Frontend File Upload Form & Secure File Sharing", "anssilaitila", "1.7.19", "1.7.20", "README.txt"),
    "wp-job-manager": ("WP Job Manager", "automattic", "2.2.2", "2.3.0", "readme.txt"),
    "integration-dynamics": ("Dynamics 365 Integration", "alexacrm", "1.3.17", "1.3.18", "readme.txt"),
    # 1.5.5 was published with a readme that still announced 1.5.4
    BARCODE: ("Barcode Scanner and Inventory manager. POS (Point of Sale)", "UkrSolution", "1.5.4", "1.5.4", "readme.txt"),
}
JOB = '{"id":"%d","status":"%s","promoted":true,"title":"Lab job","description":"lab"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _route(self):
        """(path inside WordPress, REST route) of the request, or (None, None) outside it."""
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return None, None
        path = url.path[len(PREFIX):]
        route = parse_qs(url.query).get("rest_route", [""])[0] if path == "/" else ""
        if path.startswith("/wp-json/"):
            route = path[len("/wp-json"):]
        return path, route

    def _missing(self):
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        return self._send(404, "Not found")

    def do_GET(self):
        path, route = self._route()
        if path is None:
            return self._missing()
        if route == "/wpjm-internal/v1/promoted-jobs":
            jobs = [JOB % (3, "publish")]
            if VULN and DATA:
                jobs.append(JOB % (5, "draft"))
            return self._send(200, '{"jobs":[%s]}' % ",".join(jobs), "application/json")
        for slug, (title, who, old, new, readme) in PLUGINS.items():
            if path == f"/wp-content/plugins/{slug}/{readme}":
                version = old if VULN else new
                title = "Another Plugin" if OTHER else title
                # the real Dynamics readme announces "trunk": the release is in the changelog only
                tag = "trunk" if slug == "integration-dynamics" else version
                return self._send(200, f"=== {title} ===\nContributors: {who}\nStable tag: {tag}\n\n== Changelog ==\n\n= {version} =\n* Release\n")
        if not VULN and not OTHER and path == f"/wp-content/plugins/{BARCODE}/assets/js/bundle-business-1.5.5-1713770462679.js":
            return self._send(200, "/* 1.5.5 */", "application/javascript")
        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        # fixed releases add a site-specific number to the name
        if VULN and DATA and path == f"/wp-content/uploads/wpcrm-storage/integration-dynamics-{today}.log":
            return self._send(206, f"[{today} 10:00:00] crmtoolkit.ERROR: lab entry [] []\n[{today} 10:00:01] wpcrm.CRITICAL: lab entry [] []\n")
        return self._missing()

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _, route = self._route()
        if route != "/wp/v2/docs/999999999/helpfullness" or OTHER:
            return self._send(404, '{"code":"rest_no_route","message":"No route","data":{"status":404}}', "application/json")
        if VULN:
            return self._send(404, '{"code":"rest_doc_invalid_id","message":"Invalid doc ID.","data":{"status":404}}', "application/json")
        return self._send(500, '{"code":"rest_not_logged_in","message":"You are not currently logged in.","data":null}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
