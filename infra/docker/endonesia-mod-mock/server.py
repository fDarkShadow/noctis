#!/usr/bin/env python3
"""eNdonesia Portal 8.7: mod.php places its record identifiers inside a quoted SQL string."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ENDONESIA_MODE", "patched") == "vuln"
# "" = the product, "nomarker" = same delays on another application, "slow" = every page is slow.
VARIANT = os.environ.get("ENDONESIA_VARIANT", "")
PARAMS = {("publisher", "viewarticle"): "artid", ("publisher", "viewcat"): "cid", ("diskusi", "viewdisk"): "did",
          ("galeri", "view_album"): "cid", ("content", "viewcontent"): "contid", ("about", "viewabout"): "aboutid"}
SLEEP = re.compile(r"^999999999'\|\|\(SELECT\*FROM\(SELECT\(SLEEP\(IF\((\d+)=(\d+),(\d+),0\)\)\)\)a\)\|\|'$")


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
        name = "Portal" if VARIANT == "nomarker" else "eNdonesia"
        if VARIANT == "slow" and url.path == "/mod.php":
            time.sleep(4)
        if url.path == "/index.php":
            return self._send(200, f"<html><head><title>{name}</title></head><body>Welcome to {name}</body></html>")
        if url.path != "/mod.php":
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        param = PARAMS.get((query.get("mod", [""])[0], query.get("op", [""])[0]))
        if VULN and VARIANT != "slow" and param:
            m = SLEEP.match(query.get(param, [""])[0])
            if m and m.group(1) == m.group(2):
                time.sleep(int(m.group(3)))
        self._send(200, f"<html><body>{name} - no record</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
