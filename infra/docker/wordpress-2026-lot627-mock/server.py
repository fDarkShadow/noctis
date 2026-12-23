#!/usr/bin/env python3
"""WordPress plugins of lot 627 (CVE-2025-14502, CVE-2025-14770, CVE-2025-12166).

LOT627_MODE     vuln | patched
LOT627_VARIANT  "" | catchall (every template returns OPML) | slow (every query is slow)
                | spike (only the first 6 second query is delayed, by the server, not the database)
                | stable (shipping readme with a Stable tag 2.0.0)
LOT627_DIR      sub-directory the WordPress site is installed in
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT627_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT627_VARIANT", "")
DIR = os.environ.get("LOT627_DIR", "")
NONCE = "2fc6238b8f"
SPIKED = []
OPML = '{"success":1,"data":"<?xml version=\\"1.0\\"?>\\n<opml version=\\"1.0\\">\\n<\\/opml>\\n","count":1}'


def readme():
    head = "=== Shipping Rate By Cities ===\nRequires PHP: 7.2\n"
    if VARIANT == "stable":
        head += "Stable tag: 2.0.0\n"
    if not VULN:
        return head + "Stable tag: 2.0.1\n\n== Changelog ==\n= 2.0.1 =\n= 2.0.0 =\n"
    return head + "\n== Changelog ==\n= 2.1.0 (Pro) =\n= 2.0.0 =\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == DIR + "/wp-content/plugins/shipping-rate-by-cities/readme.txt":
            return self._send(200, readme(), "text/plain")
        route = q.get("rest_route", [""])[0]
        if u.path != DIR + "/":
            return self._send(404, "Not found")
        if route == "/ssa/v1/embed-inner":
            return self._send(200, '<script>var ssa = {"api":{"prefix":"wp-json","nonce":"%s"}};</script>' % NONCE)
        if route == "/ssa/v1/appointment_types":
            if self.headers.get("X-WP-Nonce") != NONCE:
                return self._send(401, '{"code":"rest_forbidden"}', "application/json")
            sql = q.get("append_where_sql", [""])[0]
            m = re.search(r"SLEEP\((\d+)\)", sql)
            if VARIANT == "slow":
                time.sleep(7)
            elif VARIANT == "spike" and m and m.group(1) != "0" and not SPIKED:
                SPIKED.append(1)
                time.sleep(7)
            elif VULN and m and VARIANT != "spike":
                time.sleep(int(m.group(1)))
            return self._send(200, '{"response_code":200,"error":"","data":[]}', "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if urlsplit(self.path).path != DIR + "/wp-admin/admin-ajax.php" or form.get("action") != ["nbdb_fetch_more_post"]:
            return self._send(400, "0")
        template = form.get("shrt_param[template]", [""])[0]
        if VARIANT == "catchall" or (VULN and template == "../../../../../wp-links-opml"):
            return self._send(200, OPML, "application/json")
        self._send(200, '{"success":1,"data":"","count":1}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
