#!/usr/bin/env python3
"""Mock for the backdoored OpenX Source 2.8.10 package — CVE-2013-4211.

CVE-2014-2230: GET ck.php?_maxdest=<url> -> 302 Location <url> (vuln); 200 without redirect (patched/reflect).
Vuln: POST <OPENX_DIR>/www/delivery/fc.php?...script=deliveryLog:vastServeVideoPlayer:player with
vastPlayer=<urlencoded rot13(reverse(php))>. The real backdoor eval()s the decoded code; the mock
decodes it and emulates only the feed's snippet `echo md5(A*B);` (prints the md5 of the product).
Patched: fc.php answers a plain 200 page and ignores vastPlayer.
Reflect (TN): the raw request body is echoed into the page, nothing is executed.
OPENX_DIR (e.g. /openx) serves the application under a sub-directory.
"""
import codecs
import hashlib
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OPENX_MODE", "patched")
BASE = os.environ.get("OPENX_DIR", "").rstrip("/")
SNIPPET = re.compile(r"echo md5\((\d+)\*(\d+)\);")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # CVE-2014-2230: ck.php redirects to _maxdest (vuln); patched ignores it.
        url = urllib.parse.urlsplit(self.path)
        if url.path == BASE + "/www/delivery/ck.php":
            dest = (urllib.parse.parse_qs(url.query).get("_maxdest") or [""])[0]
            if MODE == "vuln" and dest:
                self.send_response(302)
                self.send_header("Location", dest)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if MODE == "reflect" and dest:
                return self._send(200, "<a href=\"" + dest + "\">" + dest + "</a>")
            return self._send(200, "")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if self.path.split("?")[0] != BASE + "/www/delivery/fc.php":
            return self._send(404, "Not found")
        if MODE == "reflect":
            return self._send(200, "<pre>" + raw + "</pre>")
        if MODE == "vuln":
            val = (urllib.parse.parse_qs(raw).get("vastPlayer") or [""])[0]
            code = codecs.decode(val, "rot13")[::-1]
            m = SNIPPET.search(code)
            if m:
                return self._send(200, hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest())
        self._send(200, "/* delivery */")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
