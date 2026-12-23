#!/usr/bin/env python3
# Mock of GLPI front/planning.php availability check, CVE-2026-139990.
# GLPI_MODE: vuln (the injected SLEEP runs when its condition is true) | patched (value quoted,
# nothing runs) | laggy (a server slow on any SLEEP text, true or false) | other (not GLPI, slow
# on a true condition). GLPI_DIR: URL prefix. Answers copied from real 11.0.8 / 11.0.9: HTTP 500
# with the "Availability - GLPI" page.
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("GLPI_MODE", "patched")
DIR = os.environ.get("GLPI_DIR", "")
PAGE = (b'<!DOCTYPE html><html><head><title>Availability - GLPI</title>'
        b'<meta property="glpi:csrf_token" content="0f0f" /></head><body></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        needed = {"genical": "1", "checkavailability": "1", "itemtype": "User", "users_id": "2"}
        if url.path != DIR + "/front/planning.php" or any(query.get(k) != [v] for k, v in needed.items()):
            self._send(404, b"Not found")
            return
        begin = query.get("begin", [""])[0]
        true = "IF(1=1,SLEEP(1)" in begin
        if (MODE in ("vuln", "other") and true) or (MODE == "laggy" and "SLEEP(" in begin):
            time.sleep(4)
        if MODE == "other":
            self._send(200, b"<html><head><title>Planning</title></head></html>")
        else:
            self._send(500, PAGE)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
