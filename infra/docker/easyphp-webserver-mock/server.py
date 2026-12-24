#!/usr/bin/env python3
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("EASYPHP_WS_MODE", "patched")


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

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"))

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html><head><title>Welcome</title></head></html>")
        elif self.path.startswith("/index.php"):
            self._send(200, "<html><head><title>EasyPHP Webserver</title></head></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        cmd = self._form().get("app_service_control", [""])[0]
        if MODE == "slow":
            time.sleep(3)
        if MODE in ("vuln", "other"):
            ping = re.match(r"ping -n (\d+) 127\.0\.0\.1$", cmd)
            if ping:
                time.sleep(min(int(ping.group(1)) - 1, 20))
            url = re.search(r"DownloadString\('(http://[^']+)'\)", cmd)
            if url:
                try:
                    urllib.request.urlopen(url.group(1), timeout=5)
                except OSError:
                    pass
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
