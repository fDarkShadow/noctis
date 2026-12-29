#!/usr/bin/env python3
"""Quiz and Survey Master REST quiz list and readme, modelled on releases 10.3.1 and 10.3.2."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | other (every API path answers another JSON list) | norest (REST disabled, vulnerable readme)
MODE = os.environ.get("QSM_MODE", "patched")
PREFIX = os.environ.get("QSM_PREFIX", "")
ROUTE = "/quiz-survey-master/v2/quizzlist/"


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

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if path == "/wp-json" + ROUTE or route == ROUTE:
            if MODE == "other":
                return self._send(200, '[{"label":"Country","value":"fr"}]')
            if MODE == "norest":
                return self._send(404, '{"code":"rest_disabled"}')
            if MODE == "vuln":
                return self._send(200, '[{"label":"Select the quiz","value":""},'
                                       '{"label":"Draft \\"quiz\\" \\u00e9\\/","value":"1"}]')
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.",'
                                   '"data":{"status":401}}')
        if path == "/wp-content/plugins/quiz-master-next/readme.txt" and MODE != "other":
            version = "10.3.2" if MODE == "patched" else "10.3.1"
            return self._send(200, "=== Quiz and Survey Master (QSM) - Easy Quiz and Survey Maker ===\n"
                                   "Stable tag: %s\n" % version, "text/plain")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
