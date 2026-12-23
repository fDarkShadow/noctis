#!/usr/bin/env python3
"""Admidio lists_show.php. Modes: vuln, patched, broken (query error on any input), other."""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ADMIDIO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/modules/groups-roles/lists_show.php":
            self._send(404, "Not found")
            return
        sql = parse_qs(url.query).get("relation_type_list", [""])[0]
        injected = sql.startswith("x\\,) AND ")
        error = MODE == "broken" or (MODE == "vuln" and injected and "UNION SELECT 2)" in sql)
        brand = "Other" if MODE == "other" else "Admidio"
        note = "Call to a member function fetchAll() on false" if error else "No entries"
        if MODE == "patched" and injected:
            note = "Invalid page view"
        self._send(200, "<!-- " + brand + " Team --><html><body>" + note + "</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
