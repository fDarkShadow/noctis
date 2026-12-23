#!/usr/bin/env python3
"""VITEC Flamingo command injection mock (CVE-2026-60121 ping.php, CVE-2026-61498 gen_graphs.php).

FLAMINGO_MODE
  vuln      the shell runs the injected echo
  patched   arguments are quoted: nothing runs
  echo      the value is reflected as is (no execution)
  catchall  every request answers the same page
  blind     the injected curl runs but the reply does not carry any output (out-of-band proof only)
"""
import os
import re
import shlex
import urllib.request
from urllib.parse import urlsplit, parse_qs

MARK = re.compile(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\);#$")

CALL = re.compile(r";curl -s (http://\S+);#$")


def run(value):
    """What a shell prints for the test's payload: the computed marker."""
    m = MARK.search(value)
    return "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))) if m else ""
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FLAMINGO_MODE", "patched")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, "<html>Flamingo NOCTIS</html>")
        elif u.path == "/admin/ajax/gen_graphs.php":
            params = parse_qs(u.query)
            out = ""
            for name in ("start", "end", "key", "format"):
                val = params.get(name, [""])[0]
                out += run(val) if MODE == "vuln" else (val if MODE == "echo" else "")
            self._send(200, out, "image/png")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        host = parse_qs(self._body()).get("host", [""])[0]
        if MODE == "catchall":
            self._send(200, "<html>Flamingo NOCTIS</html>")
        elif u.path != "/admin/ajax/ping.php":
            self._send(404, "Not found")
        elif MODE == "blind":
            m = CALL.search(host)
            if m:
                try:
                    urllib.request.urlopen(m.group(1), timeout=5).close()
                except OSError:
                    pass
            self._send(200, "PING 127.0.0.1")
        elif MODE == "vuln":
            self._send(200, "PING 127.0.0.1\n" + run(host))
        elif MODE == "echo":
            self._send(200, "ping: unknown host %s" % host)
        else:
            self._send(200, "ping: %s: Name or service not known" % shlex.quote(host))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
