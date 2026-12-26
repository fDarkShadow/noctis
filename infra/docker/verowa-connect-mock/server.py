#!/usr/bin/env python3
"""WordPress + Verowa Connect mock for CVE-2024-11460: readme and public agenda route.

VC_MODE  vuln      3.0.1, the UNION sleeps the requested number of seconds
         noreadme  vuln with the readme hidden
         blocked   3.0.1 behind a filter that drops the injection (version only)
         patched   3.0.2, search value bound as a string
         slow      3.0.2 on a slow site: every agenda answer takes 6 seconds
         other     no such plugin
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VC_MODE", "patched")
VULN = ("vuln", "noreadme", "blocked")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE != "other" and url.path == "/wp-content/plugins/verowa-connect/readme.txt" and MODE != "noreadme":
            version = "3.0.1" if MODE in VULN else "3.0.2"
            return self._send(200, "=== Verowa Connect ===\nStable tag: %s\n" % version, "text/plain")
        if MODE != "other" and query.get("rest_route") == ["/verowa/v1/agenda_event/1/"]:
            search = query.get("search_string", [""])[0]
            sleep = re.search(r'" UNION SELECT (1,){14}1 FROM \(SELECT SLEEP\((\d+)\) x\)s WHERE s\.x=1#', search)
            if MODE in ("vuln", "noreadme") and sleep:
                time.sleep(int(sleep.group(2)))
            if MODE == "slow":
                time.sleep(6)
            return self._send(200, '{"has_further_results":false,"content":""}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
