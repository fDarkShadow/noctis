#!/usr/bin/env python3
"""Mock of five products affected by 2021 injection flaws, selected with L21_PRODUCT.

  buildsmart  POST /acc/validateLogin.asp     vuln runs the WAITFOR DELAY stacked in eidValue
  dcrime      POST .../policelogin.php        vuln runs the SLEEP() injected in email
  tianxin     GET /view/Behavior/toQuery.php  vuln runs the "sleep N" line injected in objClass
  gila        GET /?c=admin                   vuln writes User-Agent to the file named by GSESSIONID
  minimouse   POST /op=command                vuln runs "curl.exe -s <url>"

L21_MODE: vuln | patched. L21_SLOW=N delays every request by N seconds (slow server control).
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L21_PRODUCT", "")
VULN = os.environ.get("L21_MODE", "patched") == "vuln"
SLOW = float(os.environ.get("L21_SLOW", "0"))
FILES = {}


def delay(pattern, value):
    m = re.search(pattern, value)
    if VULN and m:
        time.sleep(min(int(m.group(1)), 10))


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        time.sleep(SLOW)
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "dcrime" and url.path == "/digital-cyber-crime-report/policelogin.php":
            return self._send(200, "<title>Digital Crime Report Management</title>"
                                   "<form method=post><input name=email><input name=password></form>")
        if PRODUCT == "tianxin" and url.path == "/view/Behavior/toQuery.php":
            delay(r"\nsleep (\d+)\n", query.get("objClass", [""])[0])
            return self._send(200, "[]", "application/json")
        if PRODUCT == "gila":
            if url.path == "/" and query.get("c") == ["admin"]:
                m = re.search(r"GSESSIONID=\.\./\.\./([\w.-]+)", self.headers.get("Cookie", ""))
                if VULN and m:
                    FILES["/" + m.group(1)] = self.headers.get("User-Agent", "")
                return self._send(200, '<link href="lib/gila.min.css" rel="stylesheet"><form>Log In</form>')
            if url.path in FILES:
                # The stored PHP prints a product and unlinks itself.
                m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", FILES.pop(url.path))
                return self._send(200, f"NOCTIS{int(m[1]) * int(m[2])}END" if m else "")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        time.sleep(SLOW)
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        form = parse_qs(body)
        if PRODUCT == "buildsmart" and url.path == "/acc/validateLogin.asp":
            delay(r"';WAITFOR DELAY '0:0:(\d+)'--", form.get("eidValue", [""])[0])
            return self._send(200, "<title>BuildSmart Accounting</title>Invalid login")
        if PRODUCT == "dcrime" and url.path == "/digital-cyber-crime-report/policelogin.php":
            delay(r"SLEEP\((\d+)\)", form.get("email", [""])[0])
            return self._send(200, "<title>Digital Crime Report Management</title>Invalid login")
        if PRODUCT == "minimouse" and url.path == "/op=command":
            m = re.search(r'"script":\s*"curl\.exe -s (http://[^"\s]+)"', body)
            if VULN and m:
                try:
                    urllib.request.urlopen(m.group(1), timeout=5).read()
                except OSError:
                    pass
            return self._send(200, "")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
