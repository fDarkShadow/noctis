#!/usr/bin/env python3
"""WordPress plugin mock for lot 5396 (CVE-2024-4319, 43159, 43219, 43228, 43230).

PRODUCT   plugin slug served ("other" = another plugin's readme)
LOT_MODE  vuln | patched
PREFIX    optional directory WordPress lives under
NO_PROOF  "1": the active endpoints answer 404 (release reported from its version)
CATCH_ALL "1": every admin-ajax request fails and every CSV name exists
"""
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "")
NO_PROOF = os.environ.get("NO_PROOF") == "1"
CATCH_ALL = os.environ.get("CATCH_ALL") == "1"

# slug: (readme file, readme title, contributor, affected release, fixed release)
PLUGINS = {
    "learning-management-system": ("readme.txt", "=== Masteriyo LMS \u2013 eLearning and Online Course Builder for WordPress ===",
                                   "Masteriyo, sanjiv-saha", "1.11.6", "1.12.0"),
    "advanced-cf7-db": ("README.txt", "=== Advanced Contact form 7 DB ===", "vsourz1td", "2.0.2", "2.0.3"),
    "persian-woocommerce": ("readme.txt", "\ufeff=== \u0648\u0648\u06a9\u0627\u0645\u0631\u0633 \u0641\u0627\u0631\u0633\u06cc ===",
                            "Persianscript, mahdiy", "7.1.6", "9.0.0"),
    "secupress": ("readme.txt", "=== SecuPress Free \u2014 WordPress Security ===", "SecuPress, juliobox", "2.2.5.3", "2.3"),
    "shared-files": ("README.txt", "=== Shared Files \u2013 Premium Download Manager ===", "anssilaitila, freemius", "1.7.28", "1.7.29"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _path(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX + "/") else None

    def do_GET(self):
        path = self._path()
        if path is None:
            return self._send(404, "Not found")
        if PRODUCT not in PLUGINS:
            if path.lower().endswith("/readme.txt"):
                return self._send(200, "=== Some Other Plugin ===\nContributors: other\nStable tag: 1.0.0\n")
            return self._send(404, "Not found")
        name, title, author, affected, fixed = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{PRODUCT}/{name}":
            version = affected if VULN else fixed
            return self._send(200, f"{title}\nContributors: {author}\nStable tag: {version}\n\nSample readme.\n")
        if PRODUCT == "shared-files" and not NO_PROOF and path.startswith("/wp-content/uploads/") and path.endswith(".csv"):
            # an export made two months ago, still there when the plugin is updated
            t = time.gmtime()
            y, m = (t.tm_year, t.tm_mon - 2) if t.tm_mon > 2 else (t.tm_year - 1, t.tm_mon + 10)
            if CATCH_ALL or path == f"/wp-content/uploads/{y}/{m:02d}/shared-files-leads.csv":
                return self._send(200, "id,created_at,file_list_id,name,email,phone,description,url\n", "text/csv")
        return self._send(404, "Not found")

    do_HEAD = do_GET

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if PRODUCT != "advanced-cf7-db" or NO_PROOF or self._path() != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if CATCH_ALL:
            return self._send(500, "<p>There has been a critical error on this website.</p>", "text/html")
        kind = form.get("vsz-cf7-export", [""])[0]
        if form.get("btn_export") and kind == "excel":
            if VULN:
                return self._send(500, "<p>There has been a critical error on this website.</p>", "text/html")
            return self._send(200, "error@~@You do not have the permission to export the data.", "text/html")
        return self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
