#!/usr/bin/env python3
"""RapidLoad (CVE-2024-31288), BerqWP (CVE-2024-37942) and Hurrakify (CVE-2024-54330) SSRF behaviours.

WP4198_MODE: vuln | patched | other (another product) | noself (vulnerable Hurrakify that cannot reach itself)
             | catchall (every page is the licence text)
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WP4198_MODE", "patched")
VULN = MODE in ("vuln", "noself")
GPL = "\t\t    GNU GENERAL PUBLIC LICENSE\n\t\t       Version 2, June 1991\n"
CRITICAL = "<p>There has been a critical error on this website.</p>"

READMES = {
    "unusedcss": "=== RapidLoad 2.2 - Speed Monster in One Plugin ===\nStable tag: trunk\n\n== Changelog ==\n\n= %s - 26/01/2024 =\n * fix\n"
    % ("2.2.11" if VULN else "2.2.12"),
    "searchpro": "=== BerqWP - Core Web Vitals & PageSpeed Optimization Using Cloud ===\nStable tag: %s\n"
    % ("1.7.5" if VULN else "1.7.6"),
    "hurrakify": "=== hurrakify ===\nStable tag: %s\n" % ("trunk" if VULN else "8.0.2"),
}


def fetch(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return r.read().decode("utf-8", "replace")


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

    def _json(self, code, body):
        self._send(code, body, "application/json; charset=UTF-8")

    def _handle(self, form):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "catchall":
            return self._send(200, GPL)
        if MODE == "other":
            if url.path.endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, "<html><title>Some site</title></html>")
        m = re.fullmatch(r"/wp-content/plugins/([a-z0-9-]+)/readme\.txt", url.path)
        if m and m.group(1) in READMES:
            return self._send(200, READMES[m.group(1)], "text/plain; charset=UTF-8")
        route = query.get("rest_route", "")
        if route == "/rapidload/v1/ping":
            return self._ping(query)
        if route == "/optifer/v1/store-javascript-cache" and self.command == "POST":
            if VULN and form.get("js_urls"):
                return self._json(200, '{"status":"success","urls":[]}')
            return self._json(200, "")
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == "hurraki_tooltip_proxy":
            return self._proxy(query.get("target", ""))
        return self._send(404, "Not found")

    def _ping(self, query):
        if not VULN:
            return self._json(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}')
        if "wordpress_logged_in_" not in self.headers.get("Cookie", ""):
            return self._json(401, '{"code":"rest_forbidden","data":{"status":401}}')
        m = re.fullmatch(r"0' UNION SELECT 1,0x([0-9a-f]+),3,4,5,6,7,8,9,10-- -", query.get("job_id", ""))
        if not m:
            return self._json(400, '{"code":"invalid_job","message":"A valid job is required.","data":{"status":400}}')
        target = bytes.fromhex(m.group(1)).decode()
        parts = urlsplit(target)
        if parts.hostname == "127.0.0.1" and parts.port == 1:
            return self._json(500, '{"code":"request_failed","message":"cURL error 7: Failed to connect to 127.0.0.1 port 1 '
                              'after 0 ms: Couldn\'t connect to server","data":{"status":500}}')
        try:
            fetch(target)
        except Exception:
            return self._json(500, '{"code":"request_failed","message":"cURL error 28","data":{"status":500}}')
        return self._json(200, '{"success":true,"data":"Ping successful.","response_code":200}')

    def _proxy(self, target):
        parts = urlsplit(target)
        if not VULN:
            # 8.0.1 and later: only the dictionary hosts are fetched
            return self._send(200, "0")
        if parts.scheme not in ("http", "https") or parts.port == 1:
            return self._send(500, CRITICAL)
        if parts.path.endswith("/wp-content/plugins/hurrakify/gpl.txt"):
            # the site fetching its own licence file (not reachable from inside the container)
            return self._send(500, CRITICAL) if MODE == "noself" else self._send(200, GPL)
        try:
            return self._send(200, fetch(target))
        except Exception:
            return self._send(500, CRITICAL)

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 65536)).decode("utf-8", "replace")
        self._handle({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
