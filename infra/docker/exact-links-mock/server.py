#!/usr/bin/env python3
"""Exact Links (URL Shortener Plugin For WordPress) analytics route mock.

EXACT_LINKS_MODE: vuln (analytic_id reaches SQL: SLEEP(n) delays about 8*n s), patched (the value is cast to an integer,
3.0.8 readme, a hypothetical fixed version: none is published), restonly (vuln, /wp-json not rewritten: only ?rest_route= answers), blocked (vulnerable version but the
REST route answers 403), oldblocked (release 2.3.7 with its older readme title, route answers 403), slow (every analytics reply takes 6 s, patched), absent (plugin not installed).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("EXACT_LINKS_MODE", "patched")
VERSION = "3.0.8" if MODE in ("patched", "slow") else "3.0.7"
TITLE = "URL Shortener Plugin For WordPress"
if MODE == "oldblocked":
    VERSION, TITLE = "2.3.7", "URL Shortener With Conversion Tracking  | A/B Testing | Click Tracking"
ROUTE = re.compile(r"^/exactlinks/v2/links/\d+/get_analytics$")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "absent":
            return self._send(404, '{"code":"rest_no_route"}')
        if url.path == "/wp-content/plugins/exact-links/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        route = ""
        if url.path.startswith("/wp-json/") and MODE != "restonly":
            route = url.path[len("/wp-json"):]
        elif url.path == "/":
            route = query.get("rest_route", [""])[0]
        if not ROUTE.match(unquote(route)):
            return self._send(404, "Not found", "text/plain")
        if MODE in ("blocked", "oldblocked"):
            return self._send(403, '{"code":"rest_forbidden"}')
        value = query.get("analytic_id", [""])[0]
        sleep = re.search(r"SLEEP\((\d+)\)", value)
        if MODE in ("vuln", "restonly") and sleep:
            time.sleep(8 * min(int(sleep.group(1)), 2))
        if MODE == "slow":
            time.sleep(6)
        self._send(200, json.dumps({"analyticId": value, "link": None, "browser_result": [], "date_result": []}))


if __name__ == "__main__":
    serve(Handler, Server)
