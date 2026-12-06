#!/usr/bin/env python3
# Mock for nostromo nhttpd CVE-2011-0751 ("..%2f" traversal → file read / shell).
#
# NOSTROMO_MODE: vuln | patched | blanket (answers every path with a passwd
# file — a honeypot the absent-file control must reject).
# The shell is an INERT simulator (echo + $() collapse); nothing is executed.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NOSTROMO_MODE", "patched")
TRAV = re.compile(r"^/(?:\.\.%2f)+(.*)$", re.IGNORECASE)
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def sh_eval(script):
    out = []
    for raw in script.split("\n"):
        line = raw.strip()
        if not line.startswith("echo"):
            continue
        arg = line[4:].strip()
        while True:
            m = re.search(r"\$\(([^()]*)\)", arg)
            if not m:
                break
            arg = arg[:m.start()] + sh_eval(m.group(1)) + arg[m.end():]
        out.append(arg)
    return "\n".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "nostromo 1.9.3")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _target(self):
        if MODE == "blanket":
            return "etc/passwd"
        m = TRAV.match(self.path) if MODE == "vuln" else None
        return m.group(1).lower().replace("%2f", "/") if m else None

    def do_GET(self):
        t = self._target()
        if t is None:
            self._send(404, "not found\n")
        elif MODE == "blanket" or (t.endswith("etc/passwd") and "noctis-absent" not in t):
            self._send(200, PASSWD)
        else:
            self._send(404, "not found\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        t = self._target()
        if t == "bin/sh" and MODE == "vuln":
            self._send(200, sh_eval(body))
        else:
            self._send(404, "not found\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
