#!/usr/bin/env python3
# QNAP VioStor mock: /cgi-bin/pingping.cgi?ping_ip=<value> behind Basic auth.
# Vuln: guest:guest accepted and the value reaches a shell (`ping -c 1 <value>`); the mock
# emulates the few shell constructs the feed sends (echo + expr / $((a-b)) / id).
# Patched: the value is validated as an address, nothing is executed.
# VIOSTOR_MODE=reflect echoes the raw query back (negative: reflection must not match).
import base64
import os
import re
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VIOSTOR_MODE", "patched")
EXPR = re.compile(r"echo\$\{IFS\}NOCTIS`expr\$\{IFS\}(\d+)\$\{IFS\}-\$\{IFS\}(\d+)`")
ARITH = re.compile(r"echo\$\{IFS\}NOCTIS\$\(\((\d+)-(\d+)\)\)")


def emulate(value):
    out = []
    for part in value.split(";")[1:]:
        m = EXPR.search(part) or ARITH.search(part)
        if m:
            out.append("NOCTIS%d" % (int(m.group(1)) - int(m.group(2))))
        elif part.strip() == "id":
            out.append("uid=0(admin) gid=0(administrators)")
    return "\n".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "http server")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/cgi-bin/pingping.cgi":
            return self._send(404, "Not found")
        auth = self.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            try:
                ok = base64.b64decode(auth[6:]).decode() == "guest:guest"
            except Exception:
                ok = False
        if not ok:
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="VioStor"'})
        m = re.search(r"ping_ip=([^&]*)", parts.query)
        value = unquote(m.group(1)) if m else ""
        if MODE == "reflect":
            return self._send(200, "<html>ping %s</html>" % self.path)
        if MODE == "vuln":
            return self._send(200, "PING 1 (0.0.0.1): 56 data bytes\n" + emulate(value))
        if not re.fullmatch(r"[0-9a-zA-Z.\-]*", value):
            return self._send(200, "ping: invalid address")
        self._send(200, "PING %s: 56 data bytes" % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
