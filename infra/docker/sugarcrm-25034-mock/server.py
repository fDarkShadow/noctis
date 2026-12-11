#!/usr/bin/env python3
"""SugarCRM CVE-2025-25034 mock: /service/v4/rest.php unserializes rest_data
(input_type=Serialize). Vuln mode walks the SugarCacheFile gadget (strict lengths) and
"writes" the PHP file; a GET of it evaluates the one benign echo + unlink shape."""
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("SUGAR_MODE", "patched") == "vuln"
BASE = os.environ.get("SUGAR_DIR", "")
FILES = {}

GADGET = re.compile(
    r'^O:\+?14:"SugarCacheFile":23:\{S:17:"\\00\*\\00_cacheFileName";s:(\d+):"\.\.(/[^"]*)";'
    r'S:16:"\\00\*\\00_cacheChanged";b:1;S:14:"\\00\*\\00_localStore";a:1:\{i:0;s:(\d+):"(.*)";\}\}$',
    re.S)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "/service/v4/rest.php":
            return self._send(200, '{"name":"Invalid Login","number":10,"description":"Login attempt failed"}', "application/json")
        if VULN_MODE and path.startswith(BASE + "/custom/") and path in FILES:
            code = FILES[path]
            m = re.search(r"echo 'NOCTIS'\.\((\d+)\+(\d+)\)\.'END';", code)
            if "@unlink(__FILE__)" in code:
                del FILES[path]
            if m:
                return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2))))
            return self._send(200, code)
        self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if path != BASE + "/service/v4/rest.php":
            return self._send(404, "Not found")
        if VULN_MODE and form.get("input_type") == ["Serialize"] and "rest_data" in form:
            m = GADGET.match(form["rest_data"][0])
            if m and int(m.group(1)) == len(m.group(2)) + 2 and int(m.group(3)) == len(m.group(4)):
                FILES[BASE + m.group(2)] = m.group(4)
        self._send(200, '{"name":"Invalid Login","number":10,"description":"Login attempt failed"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
