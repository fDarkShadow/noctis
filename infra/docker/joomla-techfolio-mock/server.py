#!/usr/bin/env python3
"""Joomla! Techfolio catid SQL injection mock (no CVE).

TF_MODE
  vuln      index.php?option=com_techfolio&view=techfoliodetail&catid=1' prints the PHP foreach warning
  patched   the catid is cast to an integer, no warning
  catchall  every request prints the warning (also without the quote)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TF_MODE", "patched")
WARN = "<br />\n<b>Warning</b>:  Invalid argument supplied for foreach() in <b>/var/www/components/com_techfolio/models/techfoliodetail.php</b> on line <b>41</b><br />\n"
WARN = WARN.replace("<b>Warning</b>", ">Warning<")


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
        if MODE == "catchall":
            self._send(200, "<html>" + WARN + "</html>")
        elif u.path == "/index.php":
            q = parse_qs(u.query)
            catid = q.get("catid", [""])[0]
            bad = MODE == "vuln" and q.get("option") == ["com_techfolio"] and catid.endswith("'")
            self._send(200, "<html><h1>Techfolio</h1>" + (WARN if bad else "") + "</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
