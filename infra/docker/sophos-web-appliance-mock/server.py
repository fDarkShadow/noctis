#!/usr/bin/env python3
"""Sophos Web Appliance mock — sblistpack command injection (CVE-2013-4983) and
patience.cgi file disclosure (CVE-2013-2641).

On the real appliance, POST /end-user/index.php?c=blocked&action=continue is
the "Continue" button of the block page. UsrBlocked.php base64-decodes the
`url` field, runs `/opt/ws/bin/sblistpack <domain> <user> <category>` through
shell_exec() (arguments escaped with escapeshellarg) and redirects the browser
to the decoded URL. sblistpack's get_referers() then pastes the domain, unquoted,
into a Perl backtick command (`kvlistquery $referer_list $domain`), so
`http://x.com;<cmd>` runs <cmd> as the web user. The command's output is
captured by Perl and never reaches the HTTP reply: the injection is blind.
shell_exec() waits for sblistpack, so an injected sleep delays the redirect.
Fixed in 3.7.9.1 / 3.8.1.1.

GET /cgi-bin/patience.cgi?id=<id> (CVE-2013-2641, fixed in 3.7.8.2) is the
"please wait" page shown while a large download is scanned. Before the fix the
CGI opened <state dir>/<id><suffix> without checking `id`, so
`../../../../../../../etc/passwd%00` (the NUL cuts the suffix off in Perl's
open) returned /etc/passwd. The mock resolves the path against a fake state
directory and serves a canned passwd file — the host's files are never read.

Modes (SWA_MODE):
  vuln     emulates the injected commands (sleep N, wget/curl to the OOB URL)
           before answering the redirect; prints nothing (blind).
           patience.cgi follows ../ and the NUL cut (file read).
  patched  never runs anything after the domain; answers the redirect at once.
           patience.cgi only accepts alphanumeric ids (waiting page, no file).
  tarpit   never executes; delays every request whose domain holds `;` by the
           same ~8 s, like a WAF/IPS tarpit (timing FP trap). patience.cgi
           behaves as patched.
  blanket  honeypot: patience.cgi returns the fake passwd for ANY id that
           contains "passwd", even an absent file (control FP trap); the
           block page behaves as patched.

Only the commands the noctis feed sends are emulated; nothing is passed to a
real shell.
"""
import base64
import os
import posixpath
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SWA_MODE", "patched")

BLOCK_PAGE = """<html><head><title>Sophos Web Appliance - Blocked</title></head><body>
<h1>Access blocked</h1>
<form method="post" action="/end-user/index.php?c=blocked&amp;action=continue">
<input type="hidden" name="url" value=""><input type="hidden" name="domain" value="">
<input type="submit" value="Continue"></form></body></html>
"""

PATIENCE_DIR = "/opt/ws/var/patience"
PATIENCE_SUFFIX = ".status"
FAKE_FILES = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "bin:x:1:1:bin:/bin:/sbin/nologin\n"
        "daemon:x:2:2:daemon:/sbin:/sbin/nologin\n"
        "spiderman:x:500:500::/home/spiderman:/bin/bash\n"
    ),
}
WAIT_PAGE = """<html><head><title>Sophos Web Appliance - Please wait</title>
<meta http-equiv="refresh" content="5"></head><body>
<h1>Your download is being scanned</h1><p>Please wait...</p></body></html>
"""


def patience(raw_id):
    """Return the body patience.cgi sends for this id."""
    if MODE == "blanket":
        return FAKE_FILES["/etc/passwd"] if "passwd" in raw_id else WAIT_PAGE
    if MODE != "vuln":
        # 3.7.8.2: only a plain download id is accepted.
        if re.fullmatch(r"[A-Za-z0-9]+", raw_id):
            return WAIT_PAGE
        return "<html><body><h1>Invalid request</h1></body></html>\n"
    path = PATIENCE_DIR + "/" + raw_id + PATIENCE_SUFFIX
    path = path.split("\0", 1)[0]  # Perl open() stops at the NUL byte
    path = posixpath.normpath(path)
    if path in FAKE_FILES:
        return FAKE_FILES[path]
    return WAIT_PAGE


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


def emulate(domain):
    """Mimic `/opt/ws/bin/kvlistquery $referer_list $domain` in Perl backticks."""
    segs = ("kvlistquery /opt/ws/etc/referers " + domain).split(";")
    for seg in segs[1:]:
        # `||` runs the right side only when the left failed: the emulated
        # wget always "succeeds", so keep the first alternative.
        run_segment(seg.split("||")[0])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/end-user/index.php":
            self._send(200, BLOCK_PAGE)
            return
        if parts.path == "/cgi-bin/patience.cgi":
            qs = parse_qs(parts.query, keep_blank_values=True)
            body = patience(qs.get("id", [""])[0])
            ct = "text/html" if body == WAIT_PAGE else "text/plain"
            self._send(200, body, ct=ct)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        parts = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        form = self._form()
        if (
            parts.path != "/end-user/index.php"
            or query.get("c") != "blocked"
            or query.get("action") != "continue"
        ):
            self.do_GET()
            return
        try:
            target = base64.b64decode(form.get("url", "")).decode("latin-1").strip()
        except Exception:
            target = ""
        domain = form.get("domain", "")
        if form.get("args_reason") != "filetypewarn":
            if MODE == "vuln":
                emulate(domain)
            elif MODE == "tarpit" and ";" in domain:
                time.sleep(8)
        self._send(302, "", extra={"Location": target or "/"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
