#!/usr/bin/env python3
# Mock for the PhpTax drawimage.php pfilez command injection.
#
# PTX_MODE
#   vuln    : drawimage.php runs "echo X$((a*b)) > ./file" (and "rm ./file", "sleep n") found after a ";" in pfilez; files are served back.
#   patched : the index page exists but pfilez is not executed.
#   echo    : every URL answers with the request line reflected (nothing is evaluated).
# PTX_DIR : install folder, default "/phptax"; other folders answer 404.
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("PTX_MODE", "patched")
DIR = os.environ.get("PTX_DIR", "/phptax")
FILES = {}
ECHO = re.compile(r"echo (\S+?)\$\(\((\d+)\*(\d+)\)\) > \./([A-Za-z0-9._-]+)")
RM = re.compile(r"rm \./([A-Za-z0-9._-]+)")
SLEEP = re.compile(r"sleep (\d+)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><head><title>PHPTAX echo</title></head><body>" + unquote_plus(self.path) + "</body></html>")
            return
        if not parts.path.startswith(DIR + "/") and parts.path != DIR:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        name = parts.path[len(DIR):].lstrip("/")
        if name == "index.php":
            self._send(200, "<html><head><title>PHPTAX 0.8</title></head><body>tax</body></html>")
        elif name == "drawimage.php":
            pf = dict(parse_qsl(parts.query, keep_blank_values=True)).get("pfilez", "")
            if MODE == "vuln":
                for cmd in pf.split("#")[0].split(";"):
                    m = SLEEP.fullmatch(cmd.strip())
                    if m:
                        time.sleep(min(int(m.group(1)), 10))
                    m = ECHO.search(cmd)
                    if m:
                        FILES[m.group(4)] = m.group(1) + str(int(m.group(2)) * int(m.group(3))) + "\n"
                    m = RM.search(cmd)
                    if m:
                        FILES.pop(m.group(1), None)
            self._send(200, b"\x89PNG", "image/png")
        elif name in FILES:
            self._send(200, FILES[name], "text/plain")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
