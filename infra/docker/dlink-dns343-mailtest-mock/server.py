#!/usr/bin/env python3
"""D-Link DNS-343 goAhead Mail_Test (CVE-2018-25120). Modes: vuln (runs sleep/wget), patched, slow (every reply 1 s), other (not GoAhead)."""
import os, re, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("DNS343_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "GoAhead-Webs"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def version_string(self):
        return "nginx" if MODE == "other" else "GoAhead-Webs"

    def do_GET(self):
        self._send(200, "<html><head><title>Login</title></head><body><form action=\"/goform/login\"></form></body></html>")

    def do_POST(self):
        body = self._body()
        if self.path != "/goform/Mail_Test":
            return self._send(404, "Not found")
        cmd = unquote(dict(p.partition("=")[::2] for p in body.split("&")).get("f_smtpserver", ""))
        if MODE in ("vuln", "other"):
            for c in cmd.split(";"):
                c = c.strip().replace("''", "")
                if m := re.fullmatch(r"sleep (\d+)", c):
                    time.sleep(min(int(m.group(1)), 10))
                elif m := re.fullmatch(r"wget -q -O /dev/null (http://\S+)", c):
                    try:
                        urllib.request.urlopen(m.group(1), timeout=5).read()
                    except OSError:
                        pass
        elif MODE == "slow":
            time.sleep(1)
        self._send(302, "", headers=[("Location", "/web/maintenance/test_mail_result.asp")])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
