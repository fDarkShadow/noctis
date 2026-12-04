#!/usr/bin/env python3
"""Sophos Web Appliance mock — end-user block page sblistpack command injection (CVE-2013-4983).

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

Modes (SWA_MODE):
  vuln     emulates the injected commands (sleep N, wget/curl to the OOB URL)
           before answering the redirect; prints nothing (blind).
  patched  never runs anything after the domain; answers the redirect at once.
  tarpit   never executes; delays every request whose domain holds `;` by the
           same ~8 s, like a WAF/IPS tarpit (timing FP trap).

Only the commands the noctis feed sends are emulated; nothing is passed to a
real shell.
"""
import base64
import os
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
