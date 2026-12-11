#!/usr/bin/env python3
# Mock for CVE-2001-1567 — Lotus Domino database ACL bypass with an over-long padded name.
#
# DOMINO_MODE
#   vuln     : /<db>.nsf -> 401; /<db>.ntf<+ padding>.nsf (217 chars) -> 200 database view.
#   patched  : /<db>.nsf and the padded variant -> 401.
#   catchall : /<db>.nsf -> 401; every other .nsf path, padded or not -> 200 (clean).
#   login    : padded variant -> 200 login form (clean).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DOMINO_MODE", "patched")
DBS = ("log", "setup", "names", "statrep", "catalog", "domlog", "webadmin")

VIEW = b"<html><head><title>Names &amp; Address Book</title></head><body><h1>Domino Directory</h1></body></html>\n"
LOGIN = b"<html><body><form>Please identify yourself<input type=\"password\" name=\"Password\"></form></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "Lotus-Domino/5.0.6"

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _deny(self):
        self._send(401, b"<html><body>Authorization required</body></html>\n",
                   [("WWW-Authenticate", 'Basic realm="Domino"')])

    def do_GET(self):
        path = self.path.split("?")[0]
        plain = [path == "/%s.nsf" % d for d in DBS]
        padded = False
        for d in DBS:
            name = path[1:]
            if name.startswith(d + ".ntf") and name.endswith("+.nsf") and len(name) == 217 \
                    and set(name[len(d) + 4:-4]) == {"+"}:
                padded = True
        if any(plain):
            self._deny()
        elif MODE == "vuln" and padded:
            self._send(200, VIEW)
        elif MODE == "login" and padded:
            self._send(200, LOGIN)
        elif MODE == "catchall" and path.endswith(".nsf"):
            self._send(200, VIEW)
        elif padded:
            self._deny()
        else:
            self._send(404, b"<html><body>Not Found</body></html>\n")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
