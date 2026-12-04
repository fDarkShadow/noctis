#!/usr/bin/env python3
"""SunSolve CD sscd_suncourier.pl mock — CVE-2002-0436.

The SunSolve CD web server (default port 8383) serves the SunCourier CGI at
/cd-cgi/sscd_suncourier.pl. A GET shows the request form; a POST with
step=submit hands `emailaddr` to a shell without removing metacharacters, so
`<addr>| <cmd> |` (or `<addr>| <cmd> #`) runs <cmd>; its output is never
printed.

Modes (SUNSOLVE_MODE):
  vuln     — runs every `|`-separated segment after the address: `sleep N`
             blocks, a curl/wget/perl callback fetches the OOB URL.
  patched  — input-validated script: an address that is not
             <[A-Za-z0-9._+-]+>@<[A-Za-z0-9.-]+> is rejected, nothing runs. (Sun never shipped a
             fix; this models a sanitised CGI, or a site-local fix.)

Only the commands the noctis feed sends are emulated; nothing reaches a shell.
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SUNSOLVE_MODE", "patched")
SCRIPT = "/cd-cgi/sscd_suncourier.pl"
VALID_ADDR = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+")

FORM = (
    "<html><head><title>SunSolve CD - SunCourier</title></head><body>\n"
    "<h2>SunCourier</h2>\n"
    '<form method="POST" action="/cd-cgi/sscd_suncourier.pl">\n'
    '<input type="hidden" name="step" value="submit">\n'
    'E-mail address: <input type="text" name="emailaddr">\n'
    '<input type="submit" value="Send"></form></body></html>\n'
)
SENT = "<html><body><h2>SunCourier</h2><p>Your request has been sent.</p></body></html>\n"
INVALID = "<html><body><h2>SunCourier</h2><p>Invalid e-mail address.</p></body></html>\n"


def run_command(cmd):
    """Emulate `sh -c '<cmd>'` for the feed's commands."""
    cmd = cmd.strip()
    m = re.fullmatch(r"sleep\s+(\d+)", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return
    url = None
    m = re.search(r"\b(?:curl|wget)\b[^|]*?(https?://[^\s'\")]+)", cmd)
    if m:
        url = m.group(1)
    else:  # perl IO::Socket::INET one-liner
        m = re.search(r'PeerAddr=>"([^"]+)".*?GET (/\S+) HTTP', cmd)
        if m:
            url = "http://%s%s" % (m.group(1), m.group(2))
    if url:
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass


def split_pipeline(addr):
    """Split on single `|` (pipeline), keeping `||` inside a segment."""
    return re.split(r"(?<!\|)\|(?!\|)", addr)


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

    def _not_found(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self):
        if urlsplit(self.path).path != SCRIPT:
            self._not_found()
            return
        self._send(200, FORM)

    def do_POST(self):
        if urlsplit(self.path).path != SCRIPT:
            self._not_found()
            return
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if form.get("step", [""])[0] != "submit":
            self._send(200, FORM)
            return
        addr = form.get("emailaddr", [""])[0]
        if MODE == "vuln":
            # sh: a `#` after whitespace starts a comment up to end of line.
            line = re.split(r"(?:^|\s)#", addr, maxsplit=1)[0]
            for segment in split_pipeline(line)[1:]:
                if segment.strip():
                    run_command(segment.strip())
            self._send(200, SENT)
        elif VALID_ADDR.fullmatch(addr):
            self._send(200, SENT)
        else:
            self._send(200, INVALID)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
