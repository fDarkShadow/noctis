#!/usr/bin/env python3
"""Majordomo2 mj_wwwusr mock — help-command directory traversal.

MAJORDOMO2_MODE:
  vuln         build before the first fix: `extra` joined unfiltered (CVE-2011-0049)
  vuln_bypass  build with the incomplete fix `s!/?\.\./?!!g` (CVE-2011-0063)
  patched      fixed build (>= 20110204): `s!\.\.!!g`
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MAJORDOMO2_MODE", "patched")
HELP_DIR = "/usr/local/majordomo/files/GLOBAL/help"
FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "majordom:x:1001:1001:Majordomo:/usr/local/majordomo:/bin/sh\n"
)
HELP_FILES = {HELP_DIR + "/overview": "This is the Majordomo2 help overview.\n"}
FILES = {"/etc/passwd": FAKE_PASSWD, **HELP_FILES}

PAGE = (
    "<html><head><title>Majordomo2 WWW interface</title></head><body>"
    "<h1>Majordomo</h1><p>{}</p></body></html>"
)


def filter_extra(extra):
    if MODE == "vuln":
        return extra
    if MODE == "vuln_bypass":
        return re.sub(r"/?\.\./?", "", extra)
    return re.sub(r"\.\.", "", extra)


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
        url = urlsplit(self.path)
        if url.path not in ("/cgi-bin/mj_wwwusr", "/mj_wwwusr"):
            self._send(404, "Not found", "text/plain")
            return
        q = parse_qs(url.query, keep_blank_values=True)
        if q.get("func", [""])[0] != "help":
            self._send(200, PAGE.format("Majordomo2 list server — log in to manage your subscriptions"))
            return
        extra = q.get("extra", ["overview"])[0] or "overview"
        path = posixpath.normpath(HELP_DIR + "/" + filter_extra(extra))
        body = FILES.get(path)
        if body is None:
            self._send(200, PAGE.format("No help is available for that topic."))
        else:
            self._send(200, PAGE.format("<pre>" + body + "</pre>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
