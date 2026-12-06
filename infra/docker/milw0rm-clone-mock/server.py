#!/usr/bin/env python3
"""Milw0rm Clone Script mock — CVE-2015-4137 (related.php program SQL injection).

MILW_MODE:
  vuln     unescaped program: an odd number of quotes prints PHP's mysql_num_rows warning (QoD 75).
  patched  program escaped — never a warning.
  other    no product marker on the index but would print the warning: must stay clean.
  any      prints the warning for ANY quote, even a balanced pair: must stay clean.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MILW_MODE", "patched")
DIRS = ("/milw0rm", "/milworm_script", "")
ERR = ("<br />\n<b>Warning</b>:  mysql_num_rows() expects parameter 1 to be resource, "
       "boolean given in <b>/var/www/related.php</b> on line <b>12</b><br />")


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
        marker = "Home" if MODE == "other" else ">iAm[i]nE<"
        for d in DIRS:
            if u.path in (d + "/", d + "/index.php") and (d or u.path == "/"):
                return self._send(200, "<html><body><h1>%s</h1>Exploits</body></html>" % marker)
            if u.path == d + "/related.php":
                s = parse_qs(u.query, keep_blank_values=True).get("program", [""])[0]
                odd = s.count("'") % 2 == 1
                if (MODE in ("vuln", "other") and odd) or (MODE == "any" and "'" in s):
                    return self._send(200, "<html><body>%s</body></html>" % ERR)
                return self._send(200, "<html><body>related</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
