#!/usr/bin/env python3
"""AlienVault OSSIM geoloc/graph_geoloc.php mock.

OSSIM_GEOLOC_MODE:
  vuln     date_from is concatenated into MySQL: the count(*)/rand(0) injection makes the page
           print "Duplicate entry '<hex-decoded marker>1' for key 'group_key'"
  patched  date_from is validated: the page renders the same graph for every value
  echo     every URL returns a page that quotes the whole request URL
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OSSIM_GEOLOC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>You requested %s</body></html>" % self.path)
        if u.path not in ("/ossim/geoloc/graph_geoloc.php",):
            return self._send(404, "<html>Not Found</html>")
        df = parse_qs(u.query).get("date_from", [""])[0]
        if MODE == "vuln":
            m = re.search(r"select 0x([0-9a-f]+)\)", df)
            if "'" in df and "information_schema" in df and m:
                tok = bytes.fromhex(m.group(1)).decode("latin-1")
                return self._send(200, "<html><body>Duplicate entry '%s1' for key 'group_key'</body></html>" % tok)
        return self._send(200, "<html><body>Geolocation graph</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
