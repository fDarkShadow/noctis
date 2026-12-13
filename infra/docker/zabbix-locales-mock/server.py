#!/usr/bin/env python3
"""Zabbix <= 1.6.2 locales.php extlang code injection mock.

Pure simulation (no subprocess, no PHP): the login page names Zabbix. In vuln mode
locales.php?download=1&extlang[".system('<cmd>')."]=1 "runs" the command (only `echo` with $((a+b))
arithmetic expansion and `id`) and prints its output in the reply.

ZABBIX_MODE
  vuln     the injected command runs.
  patched  the extlang key is ignored.
  echo     not this bug: every page names Zabbix and reflects the request line unexpanded.
ZABBIX_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ZABBIX_MODE", "patched")
DIR = os.environ.get("ZABBIX_DIR", "").rstrip("/")
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([-+*])\s*(-?\d+)\s*\)\)")
SYSTEM = re.compile(r"\.system\('(.*?)'\)\.")


def run(cmd):
    cmd = cmd.strip()
    if cmd == "id":
        return "uid=33(www-data) gid=33(www-data)"
    if cmd.startswith("echo "):
        def calc(m):
            a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
            return str(a + b if op == "+" else a - b if op == "-" else a * b)
        return ARITH.sub(calc, cmd[5:])
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = unquote(self.path)
        if MODE == "echo":
            self._send(200, "<html><title>Zabbix</title><body>%s</body></html>" % html.escape(raw))
            return
        base = raw.split("?")[0]
        if base == DIR + "/index.php":
            self._send(200, "<html><head><title>Zabbix 1.6.2</title></head><body>Zabbix login</body></html>")
        elif base == DIR + "/locales.php":
            out = ""
            m = SYSTEM.search(raw)
            if MODE == "vuln" and "download=1" in raw and m:
                out = run(m.group(1))
            self._send(200, "<?php\n$TRANSLATION=array(\n);\n" + out + "\n?>", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
