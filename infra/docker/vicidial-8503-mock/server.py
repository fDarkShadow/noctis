#!/usr/bin/env python3
"""VICIdial VERM_AJAX_functions.php Basic-auth SQL injection (CVE-2024-8503).

VICIDIAL_MODE   vuln: the EXP(710+SLEEP(n)) user name sleeps n seconds and the statement fails;
                patched: the user name is stripped, nothing sleeps
VICIDIAL_TARPIT "1": every request to the endpoint takes 4 s, whatever it sends
VICIDIAL_OTHER  "1": another application
"""
import base64
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("VICIDIAL_MODE", "patched") == "vuln"
TARPIT = os.environ.get("VICIDIAL_TARPIT", "") == "1"
OTHER = os.environ.get("VICIDIAL_OTHER", "") == "1"
PAYLOAD = re.compile(r"^',EXP\(710\+SLEEP\((\d)\)\),''\)#$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _user(self):
        scheme, _, value = self.headers.get("Authorization", "").partition(" ")
        if scheme != "Basic":
            return ""
        return base64.b64decode(value).decode("latin-1").partition(":")[0]

    def do_GET(self):
        path = urlsplit(self.path).path
        if OTHER:
            return self._send(404, "Not found")
        if path == "/agc/vicidial.php":
            return self._send(200, "<!-- VERSION: 2.14-709c     BUILD: 240630-0920 -->\n<html><head>"
                                   "<title>Agent web client:  Phone Login</title></head></html>")
        if path == "/VERM/VERM_AJAX_functions.php":
            if TARPIT:
                time.sleep(4)
            match = PAYLOAD.match(self._user())
            if VULN and match:
                time.sleep(int(match.group(1)))
                return self._send(500, "")
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
