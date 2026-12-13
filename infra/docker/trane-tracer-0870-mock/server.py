#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# TRANE_MODE: vuln (user listing + user record), patched (401), reflect (echoes the path
# in a page that never carries the product markers), honeypot (answers every path with both markers).
MODE = os.environ.get("TRANE_MODE", "patched")

LIST = '<list><ref name="admin" href="1042/" is="trane:SC/user/user_"/></list>'
USER = '<obj is="trane:SC/user/user"><str name="lastName" val="X"/><ref href="firstName/" name="firstName"/></obj>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "vuln":
            if p == "/evox/user/user":
                return self._send(200, LIST)
            if p == "/evox/user/user/1042":
                return self._send(200, USER)
        elif MODE == "reflect":
            return self._send(200, "<html>you asked for %s</html>" % p, "text/html")
        elif MODE == "honeypot":
            return self._send(200, LIST + USER)
        elif MODE == "patched":
            return self._send(401, "Unauthorized", "text/plain")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
