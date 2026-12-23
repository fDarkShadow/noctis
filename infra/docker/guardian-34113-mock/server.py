#!/usr/bin/env python3
"""Guardian language-system mock for CVE-2026-34113 .. 34117.

The five job pages (speech_text, translate_text, transcribe_amazon, transcribe,
text_to_subtitles) include session.php, which only sends a redirect header to an
anonymous visitor, then paste `id` into an exec() shell command line. Extend
PAGES to add another endpoint of the same product.

The mock emulates the shell for the two benign payload shapes the tests use,
without running a shell: inside `$(...)`, `sleep N` sleeps and a curl/wget URL
(rebuilt with empty `$()` removed) is fetched.

GUARDIAN_MODE: vuln, patched (session.php exits after the redirect), tarpit
(nothing is executed; every request but the `sleep 0` control answers 6 s late), other (another application
behind the same paths).
"""
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("GUARDIAN_MODE", "patched")
PAGES = ("speech_text", "translate_text", "transcribe_amazon", "transcribe",
         "text_to_subtitles")


def login_page():
    title = "Sign in" if MODE == "other" else "Language System - Login Page"
    return ("<html><head><title>" + title + "</title></head><body>"
            "<form method=\"post\"><input name=\"username\">"
            "<input type=\"password\" name=\"password\"></form></body></html>")


def run_shell(value):
    """Emulate the $(...) substitutions of an `id` value."""
    m = re.match(r"^\$\((.*)\)\$\{NOCTIS\?\}$", value, re.S)
    if not m:
        return
    cmd = m.group(1).replace("$()", "")
    sleep = re.match(r"^sleep (\d+)$", cmd)
    if sleep:
        time.sleep(min(int(sleep.group(1)), 10))
        return
    url = re.search(r"(?:curl|wget)\b[^|]*?(https?://[^\s|]+)", cmd)
    if url:
        try:
            urllib.request.urlopen(url.group(1), timeout=5).read()
        except OSError:
            pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        page = url.path.lstrip("/").removesuffix(".php")
        if url.path == "/login.php":
            self._send(200, login_page())
        elif url.path.endswith(".php") and page in PAGES:
            ident = urllib.parse.parse_qs(url.query).get("id", [""])[0]
            if MODE == "patched":
                self._send(302, "", "login.php")
                return
            if MODE == "tarpit":
                if not ident.startswith("$(sleep 0)"):
                    time.sleep(6)
            else:
                run_shell(ident)
            self._send(302, "<html></html>",
                       "job_info_get.php?id=" + urllib.parse.quote(ident))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
