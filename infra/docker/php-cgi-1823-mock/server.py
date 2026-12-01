#!/usr/bin/env python3
"""Mock php-cgi behind a CGI handler — CVE-2012-1823 query-string argument injection.

php-cgi before 5.3.12 / 5.4.2 turns a query string that holds no '=' into
command-line arguments (split on '+', each URL-decoded). With
`-d auto_prepend_file=php://input` it then runs the request body as PHP before
the requested script.

vuln    : /cgi-bin/php5 parses the query as argv. Requested directly, it
          answers "Security Alert!" unless `-d cgi.force_redirect=0`; with
          allow_url_include on and auto_prepend_file=php://input, the body is
          "executed". Only the inert expression
          `<?php echo "<marker>".(A*B);?>` is understood (evaluated with a regex,
          never with eval); any other body yields nothing.
patched : the query is never turned into argv; the script runs normally and the
          request body is ignored.

`/` and `/index.php` are a plain homepage in both modes, so the feed's loop
has to walk the path list to reach the CGI binary.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

VULN_MODE = os.environ.get("PHP_CGI_1823_MODE", "patched") == "vuln"

CGI_PATH = "/cgi-bin/php5"
HOME = b"<html><body><h1>It works!</h1></body></html>\n"
SCRIPT_OUTPUT = b"<html><body>php-cgi default script</body></html>\n"
ARITH = re.compile(rb'<\?php echo "([A-Za-z0-9]{1,32})"\.\((\d{1,9})\*(\d{1,9})\);\?>')


def cgi_argv(query):
    """php-cgi (vulnerable) argv from the query string, or [] when it holds '='."""
    if not query or "=" in query:
        return []
    return [unquote_plus(part) for part in query.split("+")]


def ini_overrides(argv):
    """Collect `-d key=value` pairs, as php-cgi's getopt loop does."""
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
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/5.3.10" if VULN_MODE else "PHP/5.3.13")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, body):
        path, _, query = self.path.partition("?")
        if path in ("/", "/index.php"):
            self._send(200, HOME)
            return
        if path != CGI_PATH:
            self._send(404, b"Not Found\n", "text/plain")
            return
        prepend = b""
        if VULN_MODE:
            ini = ini_overrides(cgi_argv(query))
            # Binary requested directly: no REDIRECT_STATUS, so php-cgi only runs
            # when force_redirect is switched off. php://input as a prepend file
            # also needs allow_url_include.
            if ini.get("cgi.force_redirect") != "0":
                self._send(200, b"<b>Security Alert!</b> The PHP CGI cannot be accessed directly.\n")
                return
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
