#!/usr/bin/env python3
import base64, json, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# KEDACOM_MODE: vuln (runs the uploaded PHP) | stored (serves it as text) | patched.
MODE = os.environ.get("KEDACOM_MODE", "patched")
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)

    def do_POST(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        if url.path != "/pmc-bin/upload_fcgi" or MODE == "patched":
            return self._send(404, "Not found")
        m = re.search(r'name="Filedata"[^\r]*\r\nContent-Type: [^\r]*\r\n\r\n(.*)\r\n--', body, re.S)
        if q.get("uploadDir") != ["../"] or not m:
            return self._send(400, "bad upload")
        FILES["/" + q.get("uploadName", [""])[0]] = m.group(1)
        self._send(200, "ok")

    def do_GET(self):
        src = FILES.get(self.path)
        if src is None:
            return self._send(404, "Not found")
        if MODE == "stored":
            return self._send(200, src, "text/plain")
        m = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)", src)
        out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else ""
        if "unlink(__FILE__)" in src:
            del FILES[self.path]
        self._send(200, out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
