#!/usr/bin/env python3
"""EPractize Subscription Manager showImg.php code-injection mock. Nothing is written to disk or executed:
the written file is kept in memory and its PHP is emulated by matching `print "NOCTIS".(A*B);`.

EPRACTIZE_MODE:
  vuln     /Subscribe/showImg.php stores the file; GET of it prints NOCTIS<A*B>
  patched  showImg.php refuses to write (403)
  echo     honeypot: stores the file and serves its raw source (never evaluates it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("EPRACTIZE_MODE", "patched")
FILES = {}
CODE = re.compile(r'<\?php print "NOCTIS"\.\((\d+)\*(\d+)\); \?>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/Subscribe/index.php":
            return self._send(200, "<html><head><title> Mailing List</title></head><body><form name='eplform'></form></body></html>")
        if u.path == "/Subscribe/showImg.php":
            if MODE == "patched":
                return self._send(403, "Forbidden")
            q = parse_qs(u.query)
            db = q.get("db", [""])[0]
            if re.fullmatch(r"[A-Za-z0-9_]+\.php", db):
                FILES[db] = unquote(q.get("email", [""])[0])
            return self._send(200, "")
        m = re.fullmatch(r"/Subscribe/([A-Za-z0-9_]+\.php)", u.path)
        if m and m.group(1) in FILES:
            src = FILES[m.group(1)]
            e = CODE.search(src)
            if MODE == "vuln" and e:
                return self._send(200, "NOCTIS%d" % (int(e.group(1)) * int(e.group(2))))
            return self._send(200, src)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
