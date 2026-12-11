#!/usr/bin/env python3
"""VICIdial mock — agc/manager_send.php `extension` command injection (CVE-2013-4467 / CVE-2013-4468).

VICIdial 2.7RC1, 2.7 and 2.8-403a pass the `extension` parameter of
OriginateVDRelogin to a shell, so `extension=;<cmd>;` runs <cmd> and the output
comes back in the page.

Modes (VICIDIAL_4467_MODE):
  vuln     the injected `echo NOCTIS`expr a + b`` is emulated (only the commands
           the noctis feed sends; nothing reaches a real shell). Only the
           VDCL / VDAD users reach the vulnerable code path.
  patched  extension is rejected; the page reflects the raw query string
           (a reflecting page must not look vulnerable).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("VICIDIAL_4467_MODE", "patched")


def emulate(ext):
    out = ""
    for seg in ext.split(";"):
        m = re.fullmatch(r"\s*echo\s+(\w*)`expr\s+(\d+)\s+\+\s+(\d+)`\s*", seg)
        if m:
            out += "%s%d\n" % (m.group(1), int(m.group(2)) + int(m.group(3)))
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        sp = urlsplit(self.path)
        if sp.path != "/agc/manager_send.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = {k: v[0] for k, v in parse_qs(sp.query, keep_blank_values=True).items()}
        if MODE == "vuln" and q.get("ACTION") == "OriginateVDRelogin" \
                and q.get("user") in ("VDCL", "VDAD") and q.get("enable_sipsak_messages") == "1":
            body = "NOTICE: SIP message sent\n" + emulate(q.get("extension", ""))
            self._send(200, body)
        else:
            self._send(200, "ERROR: invalid request\n<!-- %s -->\n" % sp.query)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
