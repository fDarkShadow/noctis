#!/usr/bin/env python3
"""Mock for the lot 6372 tests.

MOCK_PRODUCT: yii, meddream, coldfusion or videourl. MOCK_MODE vuln / patched.
MOCK_VARIANT: "catchall" echoes the whole request raw on every path, "other" answers as another product,
"oldtag" (videourl) serves the readme of releases 1.0.0.1 and 1.0.0.2,
"pathinfo" (yii) reflects only the path form, "version" (yii) has a working error handler and a requirements page.
The Yii replies follow the official 1.1.30 and 1.1.31 sources.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "yii")
VARIANT = os.environ.get("MOCK_VARIANT", "")

YII_VERSION = "1.1.30" if VULN else "1.1.31"
# conflict markers as in the published 1.0.0.3 package
VIDEO_README = (
    "=== video-sidebar-widget ===\nContributors: ulshamim, snow_walker\n<<<<<<< .mine\nTested up to: 4.0.1\n"
    "Stable tag: {tag}\n=======\nTested up to: 3.4\nStable tag: 4.3\n>>>>>>> .r981354\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, "<p>You requested " + unquote(self.path) + "</p>")
        if PRODUCT == "yii":
            return self.yii(path, query)
        if PRODUCT == "meddream":
            return self.meddream(path, query)
        if PRODUCT == "coldfusion":
            return self.coldfusion(path, url.query)
        if path == "/wp-content/plugins/video-sidebar-widget/readme.txt":
            if VARIANT == "other":
                return self._send(200, "=== Other Plugin ===\nStable tag: 1.0\n", "text/plain")
            if VARIANT == "oldtag":
                return self._send(200, "=== video-sidebar-widget ===\nStable tag: 4.3\n", "text/plain")
            return self._send(200, VIDEO_README.format(tag="1.0.0.3" if VULN else "1.0.0.4"), "text/plain")
        return self._send(404, "Not found")

    def yii(self, path, query):
        if VARIANT == "version":
            if path == "/requirements/index.php":
                return self._send(200, "<title>Yii Requirement Checker</title>\n<h1>Yii Requirement Checker</h1>\n"
                                  'PHP/8.3 <a href="https://www.yiiframework.com/">Yii Framework</a>/'
                                  f"{YII_VERSION} 2026-01-01 00:00</div>")
            return self._send(404, "<title>Page Not Found</title><h1>Page Not Found</h1>")
        route = None
        if path == "/index.php" and "r" in query and VARIANT != "pathinfo":
            route = query["r"][0]
        elif path.startswith("/index.php/") and VARIANT == "pathinfo":
            route = unquote(path[len("/index.php/"):])
        if route is None:
            return self._send(200, "home")
        if not VULN:
            route = html.escape(route, quote=False)
        heading = "Other" if VARIANT == "other" else "CHttpException"
        return self._send(200, f'<h1>{heading}</h1>\n<p>Unable to resolve the request "{route}".</p>')

    def meddream(self, path, query):
        if path == "/Pacs/radiationDoseReport.php" and "path" in query:
            name = unquote(query["path"][0])
            if not VULN:
                name = html.escape(name, quote=False)
            if VARIANT == "other":
                return self._send(200, f"<p>No report for {name}</p>")
            return self._send(200, f"<p>File [{name}] does not exist!")
        return self._send(404, "Not found")

    def coldfusion(self, path, raw_query):
        if path == "/CFIDE/adminapi/base.cfc" and raw_query == "wsdl":
            if VARIANT == "other":
                return self._send(200, "<?xml version=\"1.0\"?>\n<!--WSDL created by Apache Axis version: 1.4-->", "text/xml")
            version = "2023,0,12,330713" if VULN else "2023,0,13,330759"
            return self._send(200, '<?xml version="1.0" encoding="UTF-8"?>\n<wsdl:definitions>\n'
                              f"<!--WSDL created by ColdFusion version {version}-->\n</wsdl:definitions>", "text/xml")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
