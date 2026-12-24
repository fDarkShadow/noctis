#!/usr/bin/env python3
"""NetAlertX log viewer mock (CVE-2024-48766).

NAX_MODE:
  vuln      24.9.12 with a password: logs.php reads any file, maintenance.php redirects but keeps its body
  patched   24.10.12 with a password: both pages redirect to the login page
  fixed     24.10.12 without a password: logs.php still reads files (not affected)
  catchall  every POST returns the same passwd text (not a finding)
  other     another application (not a finding)
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NAX_MODE", "patched")
VERSIONS = {"vuln": "v24.9.12", "fixed": "v24.10.12", "patched": "v24.10.12"}
PASSWD = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\n"


def page():
    footer = '<footer class="main-footer">\n      |  Version: %s\n </footer>' % VERSIONS.get(MODE, "v24.9.12")
    return "<html><head><title>NetAlertX - mock</title></head><body>%s</body></html>" % footer


def area(item):
    content = PASSWD if item.get("filePath") == "/etc/passwd" else ""
    css = html.escape(str(item.get("textAreaCssClass", "")))
    return '<textarea class="%s" cols="70" rows="20" wrap="off" readonly>%s</textarea>' % (css, html.escape(content))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if MODE == "other":
            return self._send(404, "Not Found")
        try:
            items = json.loads(form["items"][0])
        except (KeyError, ValueError):
            items = []
        if MODE == "catchall":
            return self._send(200, "".join(
                '<textarea class="%s">%s</textarea>' % (html.escape(str(i.get("textAreaCssClass", ""))), PASSWD)
                for i in items))
        if urlsplit(self.path).path != "/php/components/logs.php":
            return self._send(404, "Not Found")
        if MODE == "patched":
            return self._send(302, "", {"Location": "/index.php"})
        self._send(200, "".join(area(i) for i in items))

    def do_GET(self):
        if urlsplit(self.path).path != "/maintenance.php" or MODE == "other":
            return self._send(404, "Not Found")
        if MODE == "patched":
            return self._send(302, "", {"Location": "/index.php"})
        if MODE == "vuln":
            return self._send(302, page(), {"Location": "index.php"})
        self._send(200, page())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
