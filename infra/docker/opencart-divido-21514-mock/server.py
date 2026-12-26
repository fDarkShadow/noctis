#!/usr/bin/env python3
"""OpenCart Divido callback mock (CVE-2024-21514).

DIVIDO_MODE
  vuln     errors displayed: the database error carries the computed value
  blind    errors hidden: a failed query is a blank 500, SLEEP(n) delays the reply
  patched  no Divido route
  echo     repeats the request body
  slow     every callback takes 7 s and answers nothing"""
import os
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("DIVIDO_MODE", "patched")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if MODE == "echo":
            self._send(200, "XPATH " + body)
            return
        if MODE == "slow":
            time.sleep(7)
            self._send(200, "")
            return
        if MODE == "patched" or self.path != "/index.php?route=extension/payment/divido/update":
            self._send(404, "The page you requested cannot be found!")
            return
        try:
            order = json.loads(body)["metadata"]["order_id"]
        except (ValueError, KeyError, TypeError):
            self._send(200, "")
            return
        error = re.match(r"0 UNION SELECT EXTRACTVALUE\(1,CONCAT\(0x7e,0x4e4f43544953,(\d+)\*(\d+),0x7e\)\),", order)
        sleep = re.match(r"0 UNION SELECT SLEEP\((\d)\),", order)
        if error and MODE == "vuln":
            value = int(error.group(1)) * int(error.group(2))
            self._send(200, "<b>Warning</b>: mysqli::query(): (HY000/1105): XPATH syntax error: '~NOCTIS%d~' in <b>mysqli.php</b>" % value)
            return
        if error and MODE == "blind":
            self._send(500, "")
            return
        if sleep and MODE == "blind":
            time.sleep(int(sleep.group(1)))
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
