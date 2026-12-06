#!/usr/bin/env python3
"""EMO Realty Manager mock — CVE-2010-5006 (googlemap/index.php cat1 SQL injection).

EMO_MODE:
  vuln     unescaped cat1: an odd number of quotes prints MySQL's syntax error (QoD 75).
  patched  cat1 escaped — never an error.
  other    not EMO (no product title) but would print the error: must stay clean.
  any      prints the error for ANY quote, even a balanced pair: must stay clean.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("EMO_MODE", "patched")
DIRS = ("/emo_virtual", "/emorealty", "")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '%s' at line 1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        title = "Home" if MODE == "other" else "EMO Realty Manager"
        for d in DIRS:
            if u.path == d + "/index.php":
                return self._send(200, "<html><head><title>%s</title></head><body>Listings</body></html>" % title)
            if u.path == d + "/googlemap/index.php":
                s = parse_qs(u.query, keep_blank_values=True).get("cat1", [""])[0]
                odd = s.count("'") % 2 == 1
                if (MODE in ("vuln", "other") and odd) or (MODE == "any" and "'" in s):
                    return self._send(200, "<html><body>%s</body></html>" % (ERR % s))
                return self._send(200, "<html><body>map</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
