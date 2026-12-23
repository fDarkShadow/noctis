#!/usr/bin/env python3
"""Mock for CVE-2019-25355 (gSOAP web server), -25438 (LabCollector) and -25441 (thesystem).
APP picks the product, MODE vuln|patched, VARIANT picks a trap."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT665_MODE", "patched") == "vuln"
APP = os.environ.get("LOT665_APP", "gsoap")
VARIANT = os.environ.get("LOT665_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
TOKEN = "n0ct1sC5rfT0kenN0ct1sC5rfT0ken12"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if APP == "gsoap" and VARIANT != "other-server":
            return "gSOAP/2.8"
        return "mock"

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if APP == "gsoap":
            if VARIANT == "passwd-everywhere":
                return self._send(200, PASSWD, "application/octet-stream")
            if path.endswith("/etc/passwd") and ".." in path and (VULN or VARIANT == "other-server"):
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(404, "Not Found")
        if APP == "thesystem":
            return self._thesystem_get(path)
        if path == "/labcollector/html/login.php":
            return self._send(200, "<html><title>LabCollector</title><form method=post>"
                              "<input name=\"login\"><input name=\"pass\" type=password></form></html>")
        return self._send(404, "Not Found")

    def _bad_host(self):
        # stands for a scan by a public IP: only the fallback Host passes ALLOWED_HOSTS
        return VARIANT == "allowed-hosts" and self.headers.get("Host", "") != "127.0.0.1"

    def _thesystem_get(self, path):
        if self._bad_host():
            return self._send(400, "Bad Request (400)")
        if path != "/run_command/":
            return self._send(404, "Not Found")
        if not VULN:
            return self._send(302, "", headers=[("Location", "/accounts/login/")])
        return self._send(200, "<a class=\"navbar-brand\">Password Management Program</a>"
                          "<form method=\"post\"><input type=\"text\" name=\"command\"></form>",
                          headers=[("Set-Cookie", "csrftoken=" + TOKEN + "; Path=/")])

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        path = urlsplit(self.path).path
        if APP == "thesystem":
            if self._bad_host():
                return self._send(400, "Bad Request (400)")
            cmd = form.get("command", "")
            if VARIANT == "echo":
                return self._send(200, cmd)
            m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", cmd)
            if VULN and path == "/run_command/" and form.get("csrfmiddlewaretoken") == TOKEN \
                    and "csrftoken=" + TOKEN in self.headers.get("Cookie", "") and m:
                return self._send(200, "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))))
            return self._send(403, "Forbidden")
        if APP == "labcollector" and path == "/labcollector/html/login.php":
            m = re.search(r"SLEEP\((\d+)\)", form.get("login", ""))
            if VARIANT == "slow":
                time.sleep(4)
            elif m and VULN:
                time.sleep(int(m.group(1)))
            return self._send(200, "<html>LabCollector: wrong login or password</html>")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
