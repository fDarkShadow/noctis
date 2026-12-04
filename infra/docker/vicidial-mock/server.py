#!/usr/bin/env python3
"""VICIdial mock — user_authorization() Basic-auth password command injection (CVE-2025-34099).

VICIdial 2.9 RC1 – 2.13 RC1, with password encryption enabled, runs
exec("../agc/bp.pl --pass=$pass") on the HTTP Basic password after stripping
only ' " \\ ; — so `<word>& <cmd> #` runs <cmd>. A failed login on
/vicidial/vicidial_sales_viewer.php answers 401 with
`Login incorrect, please try again: |<user>|<pass>|BAD|`. Fixed builds strip
every non [-_0-9A-Za-z] character from user and password.

Modes (VICIDIAL_MODE):
  vuln     unpatched filter, password encryption enabled: the injected command
           is emulated (sleep N, curl/wget callback) before the page answers.
  nohash   unpatched filter, password encryption disabled (VICIdial default):
           reflects `&#`, serves /agc/bp.pl, never executes anything.
  tarpit   unpatched-looking reflection, no /agc/bp.pl, never executes; delays
           every request whose password holds a space by the same ~8 s, like a
           WAF/IPS tarpit (timing FP trap).
  patched  fixed filter: user/password reduced to [-_0-9A-Za-z], nothing runs.

Only the commands the noctis feed sends are emulated; nothing is passed to a
real shell.
"""
import base64
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("VICIDIAL_MODE", "patched")
VIEWER = "/vicidial/vicidial_sales_viewer.php"

BP_PL = """#!/usr/bin/perl
#
# bp.pl    version 2.8
#
# Bcrypt password hashing script to be used for authentication
#
# IMPORTANT !!!!!!!!!!!!!
# The Crypt::Eksblowfish::Bcrypt perl module is REQUIRED for this script
#
$DB=0;
use DBI;
use Crypt::Eksblowfish::Bcrypt qw(en_base64);
"""


def run_segment(seg):
    seg = seg.strip()
    m = re.fullmatch(r"sleep\s+(\d+)", seg)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return
    m = re.search(r"\b(?:curl|wget)\b.*?(https?://\S+)", seg)
    if m:
        url = m.group(1).replace("$()", "")
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass


def emulate(password):
    """Mimic exec("../agc/bp.pl --pass=$pass") through /bin/sh.

    Drop the shell comment (a `#` starting a word), then split on a single `&`
    (background separator); the first part is bp.pl itself, every other one is
    attacker-controlled. `a||b` keeps `a` (the emulated fetch "succeeds").
    """
    line = "../agc/bp.pl --pass=" + password
    line = re.split(r"(?:^|(?<=\s))#", line, maxsplit=1)[0]
    parts = re.split(r"(?<!&)&(?!&)", line)
    for seg in parts[1:]:
        run_segment(seg.split("||")[0])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _basic(self):
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Basic "):
            return "", ""
        try:
            raw = base64.b64decode(hdr[6:].strip()).decode("utf-8", "replace")
        except Exception:
            return "", ""
        user, _, pw = raw.partition(":")
        return user, pw

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/agc/bp.pl":
            if MODE in ("vuln", "nohash", "patched"):
                self._send(200, BP_PL, "text/plain")
            else:
                self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if path != VIEWER:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        user, pw = self._basic()
        if MODE == "patched":
            user = re.sub(r"[^-_0-9a-zA-Z]", "", user)
            pw = re.sub(r"[^-_0-9a-zA-Z]", "", pw)
        else:
            user = re.sub(r"['\"\\\\;]", "", user)
            pw = re.sub(r"['\"\\\\;]", "", pw)
            if MODE == "vuln":
                emulate(pw)
            elif MODE == "tarpit" and " " in pw:
                time.sleep(8)

        body = "Login incorrect, please try again: |%s|%s|BAD|\n" % (user, pw)
        self._send(401, body, extra={"WWW-Authenticate": 'Basic realm="CONTACT-CENTER-ADMIN"'})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
