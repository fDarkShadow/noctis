#!/usr/bin/env python3
# Mock for the Linksys UnsecuredEnable.cgi unauthenticated settings change.
#
#   LUE_MODE=vuln    : POST /UnsecuredEnable.cgi applies the "unsecured wireless" setting without
#                      any login and answers 302 to the posted next_url.
#   LUE_MODE=patched : the CGI asks for the administration password (401).
#   LUE_MODE=always  : every POST path answers 302 to the posted next_url (an open redirector the
#                      feed's absent-path control must not report).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("LUE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(401, "<html>Unauthorized</html>", [("WWW-Authenticate", 'Basic realm="Linksys E2500"')])

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        nxt = (parse_qs(body).get("next_url") or [""])[0]
        path = self.path.split("?")[0]
        if MODE == "always" or (MODE == "vuln" and path == "/UnsecuredEnable.cgi" and nxt):
            return self._send(302, "", [("Location", "http://" + nxt)])
        if path == "/UnsecuredEnable.cgi":
            return self._send(401, "<html>Unauthorized</html>", [("WWW-Authenticate", 'Basic realm="Linksys E2500"')])
        self._send(404, "<html>Not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
