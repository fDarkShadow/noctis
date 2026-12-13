#!/usr/bin/env python3
"""Dell OpenManage Server Administrator help page topic XSS mock (CVE-2012-6272).

OMSA_MODE: vuln (topic printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OMSA_MODE", "patched")
HELP = "/help/sm/en/Output/wwhelp/wwhimpl/js/html/index_main.htm"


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><title>Dell OpenManage</title><body>>Dell OpenManage <OMSS_Help %s</body></html>" % " ".join(params.values()))
            return
        if parts.path == "/servlet/OMSALogin":
            self._send(200, "<html><body><h1>>Dell OpenManage <b>Server Administrator</b></h1></body></html>")
        elif parts.path == HELP:
            topic = params.get("topic", "")
            if MODE != "vuln":
                topic = html.escape(topic)
            self._send(200, '<html><head><script>var OMSS_Help=1;</script></head><body><iframe src="%s"></iframe></body></html>' % topic)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
