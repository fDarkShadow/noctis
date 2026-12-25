#!/usr/bin/env python3
"""ESMira-web mock: index page, VERSION file and api/studies.php.

ESMIRA_MODE    "vuln": lang=../../../server_statistics returns the statistics file in place of the study list.
ESMIRA_VERSION content of VERSION (default 3.7.3 when vuln, 3.7.4 otherwise).
ESMIRA_EMPTY   "1": no published study, so there is no statistics file.
ESMIRA_STATS_ALWAYS "1": every studies.php request returns statistics (control request must reject it).
ESMIRA_PREFIX  directory the application lives under.
ESMIRA_TITLE   page title (default ESMira).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ESMIRA_MODE", "patched") == "vuln"
VERSION = os.environ.get("ESMIRA_VERSION", "3.7.3" if VULN else "3.7.4")
EMPTY = os.environ.get("ESMIRA_EMPTY", "") == "1"
ALWAYS = os.environ.get("ESMIRA_STATS_ALWAYS", "") == "1"
PREFIX = os.environ.get("ESMIRA_PREFIX", "")
TITLE = os.environ.get("ESMIRA_TITLE", "ESMira")

STATS = '{"success":true,"serverVersion":11,"dataset":[{"days":{},"week":{},"total":{"studies":1}}]}'
STUDIES = '{"success":true,"serverVersion":11,"dataset":[{"id":1234,"title":"Lab study","published":true}]}'
NONE = '{"success":true,"serverVersion":11,"dataset":[]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        lang = parse_qs(url.query).get("lang", [""])[0]
        if path == "/":
            self._send(200, "<!DOCTYPE html><html><head><title>%s</title></head><body></body></html>" % TITLE, "text/html")
        elif path == "/VERSION":
            self._send(200, VERSION + "\n")
        elif path == "/api/studies.php":
            if ALWAYS or (VULN and not EMPTY and lang == "../../../server_statistics"):
                self._send(200, STATS, "application/json")
            else:
                self._send(200, NONE if EMPTY else STUDIES, "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
