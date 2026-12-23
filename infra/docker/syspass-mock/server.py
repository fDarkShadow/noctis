#!/usr/bin/env python3
"""sysPass installer. Modes: vuln (installed, handler open), vuln_de (German), patched (handler refuses once installed), fresh (not installed), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SYSPASS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    FORM = "<title>sysPass :: Systems Password Manager</title><form><label for=\"adminlogin\">admin</label></form>"
    LOGIN = "<title>sysPass :: Systems Password Manager</title><form><input name=\"user\"></form>"

    def _error(self, text):
        self._send(200, '{"status":1,"description":"%s","action":"","data":[],"messages":["%s"],'
                   '"container":"","csrf":null}' % (text, text), "application/json; charset=utf-8")

    def do_GET(self):
        route = self.path.partition("?")[2]
        path = self.path
        if MODE == "vuln_subdir":
            path = path[len("/syspass"):] if path.startswith("/syspass/") else ""
        if MODE == "other" or not path.startswith("/index.php"):
            self._send(404, "Not found")
        elif route == "r=install/index" and MODE == "fresh":
            self._send(200, self.FORM)
        elif route == "r=install/index":
            self._send(302, "", headers=[("Location", "index.php?r=login")])
        else:
            self._send(200, self.LOGIN)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        wanted = "/syspass/index.php?r=install/install" if MODE == "vuln_subdir" else "/index.php?r=install/install"
        if MODE == "other" or self.path != wanted:
            self._send(404, "Not found")
        elif {f.split("=")[0] for f in body.split("&")} - {"adminlogin", "adminpass"}:
            self._send(500, "unexpected install field")
        elif MODE == "patched":
            self._error("sysPass is already installed")
        elif "adminpass=" not in body:
            self._error("Administratorpasswort eingeben" if MODE == "vuln_de" else "Please, enter the admin's password")
        else:
            self._error("Master-Passwort eingeben" if MODE == "vuln_de" else "Please, enter the Master Password")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
