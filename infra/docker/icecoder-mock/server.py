#!/usr/bin/env python3
"""ICEcoder terminal endpoint. Nothing is executed: the mock only computes the arithmetic of an echo command.

ICECODER_MODE:    vuln | patched
ICECODER_VARIANT: "" | echo (a server that reflects the request body)
ICECODER_PREFIX:  install sub-directory, e.g. /ICEcoder
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("ICECODER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ICECODER_VARIANT", "")
PREFIX = os.environ.get("ICECODER_PREFIX", "")
LOGIN = "<script>window.location = 'login.php';</script>Redirecting to login..."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if VARIANT == "echo":
            return self._send(200, '{"output":"%s"}' % raw)
        if self.path != PREFIX + "/lib/terminal-xhr.php":
            return self._send(404, "Not found")
        if not VULN:
            return self._send(200, LOGIN)
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        cmd = form.get("command", "")
        if "password" not in form or not form.get("csrf"):
            return self._send(200, LOGIN)
        m = re.fullmatch(r"echo (\w*?)\$\(\((\d+)\*(\d+)\)\)", cmd)
        result = m.group(1) + str(int(m.group(2)) * int(m.group(3))) if m else ""
        # like the real terminal, the prompt repeats the command before its output
        out = '<div class="commandLine">%s</div><br>%s\n\n' % (cmd, result)
        self._send(200, json.dumps({"output": out, "user": "www-data", "cwd": "/var/www/html"}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
