#!/usr/bin/env python3
"""Sangoma NetBorder / Vega Session Controller mock — login command injection (CVE-2017-17430).

The real PHP login handler pastes the raw `reserved_username` form field into
    <login tool> --action=login --user=<username> --encrypted-password="..."
and runs it through a shell, waiting for it to finish; the output is only
logged, so the injection is blind. Fixed in 2.3.12-80-GA.

Modes (NSC_MODE):
  vuln     emulates the injected commands (sleep N, wget/curl to the OOB URL),
           prints nothing of them: the plain "invalid login" page comes back.
  tarpit   never executes; delays every login whose user name holds `;` by
           the same ~8 s, like a WAF/IPS tarpit (timing FP trap).
  patched  the user name is shell-quoted, nothing runs.

Only the commands the noctis feed sends are emulated; nothing is passed to a
real shell.
"""
import os
import re
import time
import urllib.request
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("NSC_MODE", "patched")

PAGE = """<!DOCTYPE html>
<html><head><title>Session Controller - Login</title></head><body>
<div id="login"><h2>NetBorder / Vega Session Controller</h2>
%s<form method="post" action="/" enctype="multipart/form-data">
Username <input type="text" name="reserved_username">
Password <input type="password" name="reserved_password">
<input type="submit" name="Login" value="Login"></form></div></body></html>
"""


def run_segment(seg):
    seg = seg.strip()
    m = re.fullmatch(r"sleep\s+(\d+)", seg)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return
    m = re.search(r"\b(?:wget|curl)\b.*?(https?://\S+)", seg)
    if m:
        url = m.group(1).replace("$()", "")
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass


def emulate(username):
    """Split the vendor command line on `;` outside double quotes; the first
    segment is the vendor's own command, every other one is attacker-controlled
    (the trailing `--encrypted-password=...` segment is a harmless error)."""
    line = '/usr/local/nsc/bin/nsc_auth --action=login --user=%s --encrypted-password="x"' % username
    for seg in re.findall(r'(?:"[^"]*"|[^;"])+', line)[1:]:
        # `||` runs the right side only when the left failed: the emulated
        # wget always "succeeds", so keep the first alternative.
        run_segment(seg.split("||")[0])


def form_fields(headers, body):
    ctype = headers.get("Content-Type", "")
    if "multipart/form-data" not in ctype:
        return {}
    msg = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body)
    out = {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if name:
            out[name] = part.get_payload(decode=True).decode("latin-1")
    return out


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
        if self.path.split("?")[0] in ("/", "/index.php"):
            self._send(200, PAGE % "")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        if self.path.split("?")[0] not in ("/", "/index.php"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        length = int(self.headers.get("Content-Length") or 0)
        fields = form_fields(self.headers, self.rfile.read(length))
        user = fields.get("reserved_username", "")
        if MODE == "vuln":
            emulate(user)
        elif MODE == "tarpit" and ";" in user:
            time.sleep(8)
        self._send(200, PAGE % '<p class="error">Invalid username or password</p>\n')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
