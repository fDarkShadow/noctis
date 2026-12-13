#!/usr/bin/env python3
"""phpMyRecipes recipes/viewrecipe.php r_id UNION SQL injection mock (no CVE).

PMR_MODE
  vuln     r_id is pasted into a query; an injected UNION ALL SELECT CONCAT(...,0x<hex>) prints the decoded text
  patched  r_id is cast to an integer, nothing injectable
  echo     catch-all: prints the whole URL and the product name in every page, evaluates nothing
PMR_DIR  install folder, default "" (web root); other paths answer 404 (echo answers everywhere)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PMR_MODE", "patched")
DIR = os.environ.get("PMR_DIR", "").rstrip("/")
UNION = re.compile(r"union/\*\*/all/\*\*/select/\*\*/concat\(username,0x3a,password,0x([0-9a-fA-F]+)\)", re.I)
NAV = '<a href="findrecipe.php">Find a recipe</a>'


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
        if MODE == "echo":
            return self._send(200, "<html><title>phpMyRecipes</title>>phpMyRecipes " + NAV + html.escape(unquote(self.path)) + "</html>")
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><title>phpMyRecipes</title><h1>>phpMyRecipes</h1></html>")
        if u.path != DIR + "/recipes/viewrecipe.php":
            return self._send(404, "Not found")
        rid = parse_qs(u.query, keep_blank_values=True).get("r_id", [""])[0]
        title = "Recipe not found"
        if MODE == "vuln":
            m = UNION.search(rid.replace(" ", ""))
            if m:
                title = "admin:5f4dcc3b5aa765d61d8327deb882cf99" + bytes.fromhex(m.group(1)).decode("latin-1")
        self._send(200, "<html>" + NAV + "<h1>%s</h1></html>" % html.escape(title))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
