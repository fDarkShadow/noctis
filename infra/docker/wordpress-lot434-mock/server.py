#!/usr/bin/env python3
"""WordPress mock for the lot 434 tests (The Events Calendar, WP Project Manager, WPLP Legal Pages).

LOT434_MODE: vuln | patched
LOT434_VARIANT: "" (default) | unlinked (WPLP Legal Pages not linked to its dashboard) | blocked (REST API refused) |
                catchall (every request answers the same success-looking JSON) | other (no plugin installed)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT434_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT434_VARIANT", "")

VERSIONS = {
    "the-events-calendar": ("=== The Events Calendar ===\n\nContributors: theeventscalendar, nexcess\n", "6.17.2", "6.17.3"),
    "wedevs-project-manager": ("=== Project Manager \u2013 AI Powered Project Management ===\n\nContributors: tareq1988, nizamuddinbabu, wedevs\n", "4.0.6", "4.0.7"),
    "wplegalpages": ("=== Privacy Policy Generator - WPLP Legal Pages ===\nContributors: wplegalpages\n", "3.7.0", "3.7.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _rest(self, code, body, envelope):
        if envelope:
            self._send(200, {"body": body, "status": code, "headers": {"Allow": "GET, POST"}})
        else:
            self._send(code, "" if body is None else body)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._handle("POST")

    def _handle(self, method):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            self._send(200, {"body": None, "status": 200, "headers": {}, "success": True,
                             "is_user_connected": True, "legal_pages_published": "0"})
            return
        for slug, (head, old, new) in VERSIONS.items():
            if url.path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT != "other":
                self._send(200, f"{head}Stable tag: {old if VULN else new}\n", "text/plain")
                return
        route = query.get("rest_route", [""])[0]
        if not route:
            self._send(404, "Not found", "text/plain")
            return
        envelope = "_envelope" in query
        if VARIANT == "blocked":
            self._rest(403, {"code": "rest_disabled", "message": "REST API restricted."}, False)
        elif VARIANT != "other" and route == "/pm/v2/trello" and method == "GET":
            if VULN:
                self._rest(200, None, envelope)
            else:
                self._rest(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                 "data": {"status": 401}}, envelope)
        elif VARIANT != "other" and route == "/wpl/v2/get_user_dashboard_data" and method == "POST":
            if not VULN:
                self._rest(401, {"code": "no_token", "message": "Authorization token missing.",
                                 "data": {"status": 401}}, envelope)
            elif VARIANT == "unlinked":
                self._rest(401, {"code": "rest_forbidden", "message": "Unauthorized access",
                                 "data": {"status": 401}}, envelope)
            else:
                self._rest(200, {"success": True, "is_user_connected": True, "client_site_url": "http://mock",
                                 "user_email_id": "owner@mock.invalid", "legal_pages_published": "0", "page_results": [],
                                 "api_secret": "NOCTIS_MOCK_SECRET"}, envelope)
        else:
            self._rest(404, {"code": "rest_no_route", "message": "No route was found matching the URL and request method.",
                             "data": {"status": 404}}, envelope)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
