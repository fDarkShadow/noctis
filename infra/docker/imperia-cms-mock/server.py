#!/usr/bin/env python3
"""imperia CMS site_active.pl (CVE-2026-110355): vuln (TEMPLATE escapes the include), patched, echo (another
application that reflects the parameter)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("IMPERIA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/cgi-bin/site_active.pl":
            self._send(404, "Not found")
            return
        value = parse_qs(url.query).get("TEMPLATE", [""])[0].replace("#", "")
        if MODE == "echo":
            self._send(200, "<html><body>No template named %s</body></html>" % value)
            return
        if MODE == "vuln" and value.startswith("{SITE_ACTIVE}"):
            # {% ##include ('<value>')%}: what the value leaves outside the directives is page output
            source = "{%% ##include ('%s')%%}" % value[len("{SITE_ACTIVE}"):]
            out, rest = "", source
            while "{%" in rest:
                before, _, after = rest.partition("{%")
                out += before
                _, _, rest = after.partition("%}")
            self._send(200, "<html><body>%s</body></html>" % (out + rest))
            return
        self._send(200, "<html><body></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
