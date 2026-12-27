#!/usr/bin/env python3
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CMS71_MODE", "patched")


def fetch(url, data=None):
    try:
        with urllib.request.urlopen(url, data=data, timeout=5) as r:
            return r.read()
    except Exception:
        return b""

KERNEL = "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) #1 SMP\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: getWeather passes url to cURL; patched: fixed address; catchall: kernel banner for any address;
    # other: another application
    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<title>Admin</title>")
        if u.path == "/admin/login/index.html":
            return self._send(200, "<title>智慧党建系统后台</title><h2>71CMS创先云智慧党建系统</h2>")
        if u.path == "/admin/bigdata/getweather.html":
            url = parse_qs(u.query).get("url", [""])[0]
            if MODE == "catchall":
                return self._send(200, KERNEL)
            if MODE == "vuln":
                if url == "file:///proc/version":
                    return self._send(200, KERNEL)
                if url.startswith("file://"):
                    return self._send(200, "ErrnoCouldn't open file")
                if url.startswith("http"):
                    return self._send(200, fetch(url, data=b"source=pc"))
                return self._send(200, "Errno")
            return self._send(200, '{"observe":{}}')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
