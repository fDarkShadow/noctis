#!/usr/bin/env python3
"""Mock PHP-CGI on Windows (XAMPP layout) — CVE-2024-4577 argument injection.

php-cgi.exe under a CJK code page maps the soft hyphen (0xAD, sent as %AD) to
'-' through Windows "best fit", so `?%ADd+allow_url_include%3d1+...` bypasses
the CVE-2012-1823 check (which only rejects a literal leading '-') and becomes
command-line switches. With `-d allow_url_include=1 -d
auto_prepend_file=php://input` the request body runs as PHP.

vuln    : /php-cgi/php-cgi.exe (XAMPP ScriptAlias) and /index.php (Action
          handler) turn a query without '=' into argv, %AD read as '-'.
          Requested directly, php-cgi.exe answers "Security Alert!" unless
          `-d cgi.force_redirect=0`. Only the inert expression
          `<?php echo "<marker>".(A*B);?>` is understood (evaluated with a
          regex, never with eval); any other body yields nothing.
patched : %AD stays a soft hyphen, no switch is parsed, the body is ignored.
echo    : generic honeypot — answers 200 on every path and echoes the raw
          request (line, headers, body), raw and URL-decoded. A sound feed
          reports nothing here (the request carries the expression, never its
          result).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus, unquote

from mocklib import serve

MODE = os.environ.get("PHP_CGI_MODE", "patched")

CGI_BINARY = "/php-cgi/php-cgi.exe"
SCRIPT = "/index.php"
SCRIPT_OUTPUT = b"<html><head><title>Welcome to XAMPP</title></head><body>XAMPP dashboard</body></html>\n"
ARITH = re.compile(rb'<\?php echo "([A-Za-z0-9]{1,32})"\.\((\d{1,9})\*(\d{1,9})\);\?>')


def cgi_argv(query):
    """php-cgi argv from the query string, or [] when it holds a raw '='."""
    if not query or "=" in query:
        return []
    out = []
    for part in query.split("+"):
        raw = unquote_plus(part, encoding="latin-1")
        if MODE == "vuln":
            # best-fit: U+00AD soft hyphen -> '-'
            raw = raw.replace("\xad", "-")
        out.append(raw)
    # The CVE-2012-1823 fix: only a query whose first decoded char is '-' is argv.
    return out if out[0].startswith("-") else []


def ini_overrides(argv):
    ini = {}
    i = 0
    while i < len(argv):
        if argv[i] == "-d" and i + 1 < len(argv):
            key, _, value = argv[i + 1].partition("=")
            ini[key.strip()] = value.strip()
            i += 2
        else:
            i += 1
    return ini


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/8.1.25" if MODE == "vuln" else "PHP/8.1.29")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self, body):
        head = self.requestline + "\r\n" + str(self.headers)
        txt = head + "\r\n" + body.decode("latin-1")
        out = "<html><body><pre>" + txt + "</pre>\n" + unquote_plus(unquote(txt)) + "</body></html>"
        self._send(200, out)

    def _handle(self, body):
        if MODE == "echo":
            self._echo(body)
            return
        path, _, query = self.path.partition("?")
        if path == "/":
            self._send(302, b"", "text/html")
            return
        if path not in (CGI_BINARY, SCRIPT):
            self._send(404, b"Not Found\n", "text/plain")
            return
        ini = ini_overrides(cgi_argv(query))
        if path == CGI_BINARY and ini.get("cgi.force_redirect") != "0":
            self._send(200, b"<b>Security Alert!</b> The PHP CGI cannot be accessed directly.\n")
            return
        prepend = b""
        if ini.get("allow_url_include") in ("on", "1") and ini.get("auto_prepend_file") == "php://input":
            m = ARITH.search(body)
            if m:
                prepend = m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode()
        self._send(200, prepend + SCRIPT_OUTPUT)

    def do_GET(self):
        self._handle(b"")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(self.rfile.read(length) if length > 0 else b"")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
