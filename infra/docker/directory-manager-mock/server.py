#!/usr/bin/env python3
# Mock for CVE-2001-1020 — Vibechild Directory Manager < 0.91: edit_image.php
# passes userfile_name unfiltered to passthru().
#
# DM_MODE
#   vuln    : /directory_manager/edit_image.php runs the shell fragment after ";"
#             (emulated: "echo <text>" and "echo $((a*b))"); output in the page.
#   patched : the parameter is escaped, the page only quotes the file name.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("DM_MODE", "patched") == "vuln"
PATH = "/directory_manager/edit_image.php"


def shell(cmd):
    cmd = cmd.strip()
    m = re.fullmatch(r"echo \$\(\((\d+)\*(\d+)\)\)", cmd)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if cmd.startswith("echo "):
        return cmd[5:]
    return "sh: %s: command not found" % cmd.split(" ")[0]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != PATH:
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        q = parse_qs(u.query)
        name = q.get("userfile_name", [""])[0]
        out = ""
        if VULN and ";" in name:
            out = "\n".join(shell(p) for p in name.split(";")[1:] if p.strip())
        shown = name.replace("<", "&lt;") if not VULN else ""
        return self._send(200, "<html><body><h1>Edit image</h1><pre>%s</pre><p>%s</p></body></html>" % (out, shown))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
