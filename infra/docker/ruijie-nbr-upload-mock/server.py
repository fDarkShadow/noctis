#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("NBRUP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            foot = "example" if MODE == "other" else "support.ruijie.com.cn"
            self._send(200, f'<html><a href="http://{foot}">NBR</a></html>')
        elif url.path.startswith("/ddi/server/upload/") and url.path in self.files:
            src = self.files[url.path]
            m = re.search(r"\((\d+)\*(\d+)\)", src)
            if MODE == "unread":
                self._send(404, "Not found")
            elif MODE == "stored":
                self._send(200, src)
            elif m:
                del self.files[url.path]
                self._send(200, f"--noctisboundary\nNOCTIS{int(m.group(1)) * int(m.group(2))}END")
            else:
                self._send(200, "")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        m = re.search(r"(?:^|&)name=([A-Za-z0-9.]+)", url.query)
        if MODE == "patched" or url.path != "/ddi/server/fileupload.php" or not m:
            self._send(403, "Forbidden")
            return
        self.files["/ddi/server/upload/" + m.group(1)] = data
        self._send(200, '{"success":true}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
