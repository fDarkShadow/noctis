#!/usr/bin/env python3
"""AiOPMSD Final 1.0.0: the listing pages build their SQL query from the request parameter and print PDO errors."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("AIOPMSD_MODE", "patched") == "vuln"
# page -> parameter it reads
PAGES = {"search.php": "q", "actor.php": "actor", "director.php": "director", "country.php": "country",
         "quality.php": "quality", "year.php": "year", "genre.php": "genre"}
ERROR = "Koneksi atau query bermasalah: "


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        page = url.path.rsplit("/", 1)[-1]
        param = PAGES.get(page)
        if param is None:
            return self._send(404, "Not found")
        # The application turns '-' into a space before building the query.
        value = parse_qs(url.query).get(param, [""])[0].replace("-", " ")
        if VULN and "'" in value:
            m = re.search(r"extractvalue\(1,concat\(0x7e,md5\((\d+)\)\)\)", value)
            if m and value.rstrip().endswith("#"):
                digest = hashlib.md5(m.group(1).encode()).hexdigest()
                return self._send(200, f"{ERROR}SQLSTATE[HY000]: General error: 1105 XPATH syntax error: "
                                       f"'~{digest[:31]}'<br/>")
            return self._send(200, ERROR + "SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error "
                                          "in your SQL syntax<br/>")
        # Patched: the value is bound as a parameter and simply matches no movie.
        self._send(200, "<html><head><title>Search - Movie Anime City</title></head><body>"
                        "<h1>Search result</h1><div class=\"episodes\"></div></body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
