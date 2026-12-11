#!/usr/bin/env python3
"""VICIdial mock — manager_send.php OriginateVDRelogin command injection (CVE-2013-4468).

vuln: with the sipsak options on, the extension value is run by a shell and its
output printed. Only `echo NOCTIS$((a+b))` is emulated; nothing is passed to a
real shell. patched: the extension is reflected sanitised, nothing evaluated.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("VICIDIAL_4468_MODE", "patched") == "vuln"


def emulate(ext):
    out = ""
    for seg in ext.split(";"):
        m = re.fullmatch(r"\s*echo\s+NOCTIS\$\(\((\d+)\+(\d+)\)\)\s*", seg)
        if m:
            out += "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2)))
    return out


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
        sp = urlsplit(self.path)
        if sp.path != "/agc/manager_send.php":
            self._send(404, "Not found")
            return
        q = {k: v[0] for k, v in parse_qs(sp.query).items()}
        if q.get("ACTION") != "OriginateVDRelogin" or q.get("user") not in ("VDCL", "VDAD"):
            self._send(200, "ERROR: invalid action\n")
            return
        ext = q.get("extension", "")
        if VULN and q.get("enable_sipsak_messages") == "1" and q.get("allow_sipsak_messages") == "1":
            self._send(200, emulate(ext) + "Originate command sent\n")
        else:
            safe = re.sub(r"[^-_0-9a-zA-Z]", "", ext)
            self._send(200, "Originate command sent for extension %s\n" % safe)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
