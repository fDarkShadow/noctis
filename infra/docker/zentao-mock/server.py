#!/usr/bin/env python3
"""ZenTao mock for CVE-2022-4984.

ZENTAO_MODE=vuln runs the SQL carried by the posted `account` value (error message or delay); patched quotes it.
ZENTAO_VERSION sets the version announced by ?mode=getconfig, ZENTAO_PREFIX serves the application in a
sub-directory, ZENTAO_ERRORS=hidden keeps database errors out of the page.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ZENTAO_MODE", "patched") == "vuln"
VERSION = os.environ.get("ZENTAO_VERSION", "16.5.beta1" if VULN else "17.0")
PREFIX = os.environ.get("ZENTAO_PREFIX", "")
HIDDEN = os.environ.get("ZENTAO_ERRORS", "") == "hidden"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + "/index.php":
            return self._send(404, "Not found")
        if parse_qs(url.query).get("mode") == ["getconfig"]:
            config = {"version": VERSION, "requestType": "PATH_INFO", "sessionVar": "zentaosid"}
            return self._send(200, json.dumps(config, separators=(",", ":")), "text/html")
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        account = form.get("account", [""])[0]
        # ZenTao drops POST values unless the Referer is the application itself.
        referer = self.headers.get("Referer", "")
        own = "://" + self.headers.get("Host", "")
        if VULN and own in referer:
            error = re.search(r"' and extractvalue\(1,concat\(0x7e,(\d+)\*(\d+),0x7e\)\)", account)
            if error and not HIDDEN:
                value = int(error.group(1)) * int(error.group(2))
                return self._send(200, "<b>Fatal error</b>: General error: 1105 XPATH syntax error: '~%d~'" % value)
            sleep = re.search(r"' union select sleep\((\d)\),2,3,4,5,6,7-- -", account)
            if sleep:
                time.sleep(int(sleep.group(1)))
        return self._send(200, "<html><title>ZenTao</title></html>")

    def do_GET(self):
        self._page()

    def do_POST(self):
        self._page()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
