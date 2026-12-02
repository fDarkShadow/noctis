#!/usr/bin/env python3
"""Nette Framework mock — MicroPresenter `callback` code injection (CVE-2020-15227).

Emulates the built-in Nette:Micro presenter of nette/application:
  vuln     (< 3.0.6): calls the `callback` query parameter as a PHP function,
                      binding the other query parameters by name, and renders the
                      returned string (only shell_exec and md5 are emulated).
  patched  (3.0.6):   only accepts a Closure -> 500 InvalidStateException page.

NETTE_MODE    vuln | vuln_noshell | patched
              vuln_noshell: shell_exec is in disable_functions (PHP 8 throws an
              Error -> 500), so only the md5 proof works.
NETTE_ROUTER  route (default): /nette.micro/ and /index.php/nette.micro/
              simple: SimpleRouter, /?presenter=Nette:Micro only

Behaviour checked against real nette/application 3.0.5 / 3.0.6 on PHP 8.3.
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("NETTE_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noshell")
SHELL = MODE == "vuln"
ROUTER = os.environ.get("NETTE_ROUTER", "route")

# `echo NOCTIS$((<a>+<b>))` as a POSIX shell would run it: the arithmetic is
# evaluated. Anything else is not emulated.
ECHO_CMD = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")

ERROR_500 = ("<!DOCTYPE html><html><head><title>Server Error</title></head><body>"
             "<h1>Server Error</h1><p>We're sorry! The server encountered an internal "
             "error and was unable to complete your request.</p></body></html>")
NOT_FOUND = ("<!DOCTYPE html><html><head><title>Page Not Found</title></head><body>"
             "<h1>Page Not Found</h1></body></html>")
HOME = "<!DOCTYPE html><html><head><title>Nette app</title></head><body>Welcome</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("X-Powered-By", "Nette Framework 3")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _is_micro(self, path, params):
        if ROUTER == "simple":
            return path in ("/", "/index.php") and params.get("presenter") == "Nette:Micro"
        return path.rstrip("/") in ("/nette.micro", "/index.php/nette.micro")

    def _micro(self, params):
        if not VULN:
            return self._send(500, ERROR_500)
        cb = params.get("callback")
        if cb == "shell_exec":
            cmd = params.get("command")  # PHP 8 parameter name
            if cmd is None:
                return self._send(500, ERROR_500)  # Missing parameter $command
            if not SHELL:
                return self._send(500, ERROR_500)  # disabled function
            m = ECHO_CMD.match(cmd)
            out = "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))) if m else ""
            return self._send(200, out)
        if cb == "md5":
            s = params.get("string")  # PHP 8 parameter name
            if s is None:
                return self._send(500, ERROR_500)
            return self._send(200, hashlib.md5(s.encode()).hexdigest())
        return self._send(500, ERROR_500)

    def do_GET(self):
        u = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if self._is_micro(u.path, params):
            return self._micro(params)
        if u.path in ("/", "/index.php"):
            return self._send(200, HOME)
        return self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
