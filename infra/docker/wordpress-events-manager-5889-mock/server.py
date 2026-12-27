#!/usr/bin/env python3
"""Events Manager AJAX location search (CVE-2024-5889).

EM_MODE: vuln (country printed as sent), patched (encoded, 6.4.9), subdir (vuln under /blog), nomap (maps turned
off, readme announces 6.4.8), echo (every parameter echoed on an unrelated page).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("EM_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        version = "6.4.9" if MODE == "patched" else "6.4.8"
        if MODE == "echo":
            self._send(200, "<html><body>" + unquote(url.query) + "</body></html>")
        elif url.path == PREFIX + "/wp-content/plugins/events-manager/readme.txt":
            self._send(200, "=== Events Manager - Calendar, Bookings, Tickets, and more!  ===\nStable tag: "
                       + version + "\n\n== Changelog ==\n= " + version + " =\n", "text/plain")
        elif url.path == PREFIX + "/wp-admin/admin-ajax.php" and query.get("action") == ["search_locations"]:
            if MODE == "nomap":
                self._send(200, "")
                return
            args = json.dumps({"ajax": True, "country": query.get("country", [""])[0]}, separators=(",", ":"))
            if MODE == "patched":
                args = html.escape(args)
            self._send(200, "<div class='em-locations-map-coords' style='display:none'>" + args + "</div>")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
