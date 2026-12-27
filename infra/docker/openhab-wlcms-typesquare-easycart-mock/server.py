#!/usr/bin/env python3
"""Stand-in for four targets of lot 5395, chosen by LOT_PRODUCT (openhab, wlcms, typesquare, easycart).

LOT_MODE: "" (the product), "other" (another product at the same paths), "catchall" (every path gets the same
success reply), "nolist" (easycart: no report file listed), "blocked" (/wp-admin answers 403).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_VARIANT", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "openhab")
MODE = os.environ.get("LOT_MODE", "")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
ERROR_PAGE = '<!DOCTYPE html><html><body id="error-page"><div class="wp-die-message">expired</div></body></html>'


def readme(title, version):
    return "=== %s ===\nContributors: x\nStable tag: %s\n\n== Changelog ==\n\n= %s =\nFix.\n" % (title, version, version)


def listing(path, names):
    links = "".join('<a href="%s">%s</a>\n' % (n, n) for n in names)
    return "<html><head><title>Index of %s</title></head><body><h1>Index of %s</h1>\n%s</body></html>" % (
        path, path, links)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))

    def _handle(self, form):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "catchall":
            return self._send(200, PASSWD)
        other = MODE == "other"
        if PRODUCT == "openhab":
            if path == "/rest/":
                info = "" if other else ',"runtimeInfo":{"version":"%s"}' % ("4.2.0" if VULN else "4.2.1")
                return self._send(200, '{"version":"8"%s,"links":[]}' % info, "application/json")
            if path.startswith("/cometvisu/..%252f") and path.endswith("etc%252fpasswd") and VULN:
                return self._send(200, PASSWD, "application/octet-stream")
        elif PRODUCT == "wlcms":
            if path == "/wp-content/plugins/white-label-cms/readme.txt":
                return self._send(200, readme("Another CMS" if other else "White Label CMS",
                                              "2.7.3" if VULN else "2.7.4"), "text/plain")
        elif PRODUCT == "typesquare":
            if path == "/wp-content/plugins/xserver-typesquare-webfonts/readme.txt":
                return self._send(200, readme("Other Webfonts" if other else "TypeSquare Webfonts",
                                              "2.0.7" if VULN else "2.0.8"), "text/plain")
            if path == "/wp-admin/admin-post.php" and self.command == "POST":
                if MODE == "blocked":
                    return self._send(403, "Forbidden")
                if VULN and "fontThemeUseType" in parse_qs(form):
                    return self._send(403, ERROR_PAGE)
                return self._send(200, "")
        elif PRODUCT == "easycart":
            if path == "/wp-content/plugins/wp-easycart/readme.txt":
                title = "Other Shop" if other else "Shopping Cart & eCommerce Store"
                return self._send(200, readme(title, "5.6.4" if VULN else "5.6.5"), "text/plain")
            if path == "/wp-content/uploads/":
                return self._send(200, listing(path, ["2024/"]))
            if path == "/wp-content/uploads/2024/":
                return self._send(200, listing(path, ["03/"]))
            if path == "/wp-content/uploads/2024/03/":
                names = ["photo.jpg"]
                if VULN and MODE != "nolist":
                    names.append("order-report-2024-01-01_2024-03-01-48213377.csv")
                return self._send(200, listing(path, names))
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
