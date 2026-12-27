#!/usr/bin/env python3
"""WordPress mock: Quiz Maker results report, Poll Maker author search, Newsletter API key check.

WPM_MODE    "vuln" or "patched"
WPM_FLAVOR  "" (WordPress at the web root), "catchall" (every request gets the same page that
            quotes both markers) or "no-pretty" (REST only through ?rest_route=)
WPM_PREFIX  optional directory WordPress lives under
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPM_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("WPM_FLAVOR", "")
PREFIX = os.environ.get("WPM_PREFIX", "")
CATCHALL_BODY = (
    '{"status":true,"rows":"<table id=\'ays-results-table\'>",'
    '"results":[{"id":1,"text":"x"}],"message":"Email address not found"}'
)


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

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if FLAVOR == "catchall":
            return self._send(200, CATCHALL_BODY)
        if url.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = query.get("action", [""])[0]
        if action == "ays_show_results":
            if not VULN:
                return self._send(403, "-1")
            return self._send(200, json.dumps({"status": True, "rows": "<table id='ays-results-table'></table>"}, separators=(",", ":")))
        if action == "ays_poll_create_author":
            found = VULN and query.get("search", [""])[0] == "1"
            results = [{"id": 1, "text": "admin"}] if found else []
            return self._send(200, json.dumps({"results": results}, separators=(",", ":")))
        return self._send(400, "0")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if FLAVOR == "catchall":
            return self._send(200, CATCHALL_BODY)
        pretty = url.path == PREFIX + "/wp-json/newsletter/v1/unsubscribe" and FLAVOR != "no-pretty"
        plain = url.path == PREFIX + "/index.php" and parse_qs(url.query).get("rest_route") == ["/newsletter/v1/unsubscribe"]
        if not (pretty or plain):
            return self._send(404, "Not found")
        try:
            key = json.loads(raw).get("api_key")
        except (ValueError, AttributeError):
            key = None
        # PHP < 8: the number 0 compares equal to any key that does not start with a digit.
        accepted = VULN and key == 0 and key is not False
        code, message = (404, "Email address not found") if accepted else (403, "Wrong API key")
        body = {"code": "-1", "message": message, "data": {"status": code}}
        return self._send(code, json.dumps(body), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
