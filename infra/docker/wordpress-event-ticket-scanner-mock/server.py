#!/usr/bin/env python3
"""WordPress with Event Tickets with Ticket Scanner. ETS_MODE: vuln (2.8.5) or patched (2.8.6).

ETS_PLAIN=1 serves only ?rest_route=, ETS_LOGIN_REQUIRED=1 closes the routes on the vulnerable build,
ETS_VERSION sets the readme version (an old one checks that the feed does not probe it),
ETS_CATCHALL=1 answers every path with the same empty 200, ETS_OTHER=1 is a WordPress without the plugin.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ETS_MODE", "patched") == "vuln"
ROUTE = "/event-tickets-with-ticket-scanner/ticket/scanner"
NONCE = "91cb1a4548"
VERSION = os.environ.get("ETS_VERSION") or ("2.8.5" if VULN else "2.8.6")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"))

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if os.environ.get("ETS_CATCHALL"):
            return self._send(200, "", "text/html")
        if os.environ.get("ETS_OTHER"):
            return self._send(404, "Not found", "text/html")
        if url.path == "/wp-content/plugins/event-tickets-with-ticket-scanner/readme.txt":
            return self._send(200, f"=== Event Tickets with Ticket Scanner ===\nStable tag: {VERSION}\n", "text/plain")
        route = query.get("rest_route", [""])[0]
        if not route and url.path.startswith("/wp-json/") and not os.environ.get("ETS_PLAIN"):
            route = url.path[len("/wp-json"):]
        if route == ROUTE + "/ping":
            img = f"http://{self.headers.get('Host')}/wp-content/plugins/event-tickets-with-ticket-scanner/img/"
            return self._json(200, {"success": True, "data": {"time": 1798117621, "img_pfad": img, "nonce": NONCE}})
        if route == ROUTE + "/downloadPDFTicketBadge":
            if not VULN or os.environ.get("ETS_LOGIN_REQUIRED"):
                return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                        "data": {"status": 401}})
            if query.get("nonce", [""])[0] != NONCE:
                return self._json(200, {"success": False, "data": "Security check failed"})
            return self._send(200, "null")
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
