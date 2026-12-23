#!/usr/bin/env python3
"""Mock for the lot 682 SQL injection tests (CVE-2019-25636, -25639, -25640, -25641, -25643).

LOT682_APP=<CVE> picks the product; "<CVE>:nomarker" drops the product name from the home page,
"<CVE>:slow" delays every answer alike. LOT682_MODE=vuln runs the SLEEP(IF(cond,4,0)) of a
parameter that breaks out of its SQL context; patched quotes the value.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("LOT682_MODE", "patched") == "vuln"
APP, _, VARIANT = os.environ.get("LOT682_APP", "CVE-2019-25636").partition(":")
SPEC = {"CVE-2019-25636": {"title": "Zeeways", "points": [["news_details.php", "id"], ["jobs_details.php", "id"], ["job_cmp_details.php", "id"]], "q": "\""}, "CVE-2019-25640": {"title": "Inout Scripts", "points": [["articles/portalLogin.php", "p"], ["articles/portalLogin.php", "u"]], "q": "'"}, "CVE-2019-25641": {"title": "NetArtMedia Vlog System", "points": [["index.php", "email"]], "q": "'"}, "CVE-2019-25639": {"title": "Matri", "points": [["simplesearch_results.php", "txtGender"], ["locational_results.php", "cboCountry"], ["advsearch_results.php", "religion"]], "q": "'"}, "CVE-2019-25643": {"title": "Endonesia", "points": [["banners.php", "bid"]], "q": ""}}
SPEC_APP = SPEC[APP]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, params):
        path = urlparse(self.path).path.lstrip("/")
        for script, name in SPEC_APP["points"]:
            if path == script and name in params:
                if VARIANT == "slow":
                    time.sleep(4)
                    return self._send(200, "ok")
                pattern = re.escape(SPEC_APP["q"]) + r".*SLEEP\(IF\(1=1,4,0\)\)" if SPEC_APP["q"] else r"^-1 OR .*SLEEP\(IF\(1=1,4,0\)\)"
                if VULN and re.search(pattern, params[name]):
                    time.sleep(4)
                return self._send(200, "<html>results</html>")
        if path in ("", "index.php", "articles/index.php"):
            title = "Some other site" if VARIANT == "nomarker" else "Welcome to " + SPEC_APP["title"]
            return self._send(200, "<html><title>%s</title></html>" % title)
        return self._send(404, "Not found")

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        self._handle({k: v[0] for k, v in q.items()})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        self._handle({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
