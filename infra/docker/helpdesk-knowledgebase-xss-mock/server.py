#!/usr/bin/env python3
"""HelpDesk knowledgebase.php searchvalue mock (no CVE).

GET <dir>/index.php                                      home page (">HelpDesk" + "Powered by <")
GET <dir>/knowledgebase.php?act=search&searchvalue=<v>   value echoed into an input attribute

HDK_MODE:
  vuln     searchvalue is printed unencoded
  patched  searchvalue is HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no product name)
HDK_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("HDK_MODE", "patched")
DIR = os.environ.get("HDK_DIR", "")

FOOT = "<div>Powered by <a href='#'>HelpDesk Software</a></div>"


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
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><body><h1>>HelpDesk</h1>%s</body></html>" % FOOT)
        if u.path == DIR + "/knowledgebase.php" and params.get("act") == "search":
            val = params.get("searchvalue", "")
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(200, "<html><body><h1>>HelpDesk</h1><form><input name='searchvalue' "
                                   "value=\"%s\"></form>%s</body></html>" % (val, FOOT))
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
