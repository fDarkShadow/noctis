#!/usr/bin/env python3
"""Mock MapServer for Windows (MS4W) Apache — CVE-2012-2950.

MS4W 2.0 to 3.0.4 serve the bundled PHP CGI binary at /cgi-bin/php.exe.
Apache passes a query string holding no '=' to a CGI as argv (split on '+',
each URL-decoded), and the bundled PHP (< 5.3.12) honours those switches.

vuln    : /cgi-bin/php.exe parses the query as php.exe argv. Requested directly
          it answers "Security Alert!" unless `-d cgi.force_redirect=0`; with
          allow_url_include on and auto_prepend_file=php://input the request
          body is "executed". Only the inert expression
          `<?php echo "<marker>".(A*B);?>` is understood (evaluated with a regex,
          never with eval); any other body yields nothing.
          MS4W_PHP_BUILD=cli switches to the CLI php.exe behaviour (see below).
patched : (3.0.6 layout) /cgi-bin/php.exe is no longer reachable: 403.

/index.phtml is the MS4W home page in both modes.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

VULN_MODE = os.environ.get("MS4W_MODE", "patched") == "vuln"

CGI_PATH = "/cgi-bin/php.exe"
HOME = (
    b"<html><head><title>MS4W - MapServer 4 Windows</title></head>\n"
    b"<body><h1>MS4W - MapServer 4 Windows</h1>"
    b"<p>Version " + (b"3.0.4" if VULN_MODE else b"3.0.6") + b"</p></body></html>\n"
)
# Inert probe body, optionally led by a CGI header line written as PHP escapes.
ARITH = re.compile(
    rb'<\?php echo "((?:Content-Type: text/plain\\r\\n\\r\\n)?)([A-Za-z0-9]{1,32})"\.\((\d{1,9})\*(\d{1,9})\);\?>'
)
# MS4W_PHP_BUILD=cli: /cgi-bin/php.exe is the CLI build. It takes the switches
# from the query too, but with no script argument it runs stdin (the request
# body) and prints no CGI headers: Apache relays the output only when it starts
# with a header line, else answers 500.
CLI_BUILD = os.environ.get("MS4W_PHP_BUILD", "cgi") == "cli"


def evaluate(body):
    """Output of the inert probe body, or None for anything else."""
    m = ARITH.search(body)
    if not m:
        return None
    head = b"Content-Type: text/plain\r\n\r\n" if m.group(1) else b""
    return head + m.group(2) + str(int(m.group(3)) * int(m.group(4))).encode()


def cgi_argv(query):
    """Apache CGI argv from the query string, or [] when it holds '='."""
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
        self.send_header("Server", "Apache/2.2.21 (Win32) PHP/5.3.10" if VULN_MODE else "Apache/2.2.22 (Win32) PHP/5.3.13")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, body):
        path, _, query = self.path.partition("?")
        if path in ("/", "/index.phtml"):
            self._send(200, HOME)
            return
        if path != CGI_PATH:
            self._send(404, b"<h1>Not Found</h1>\n")
            return
        if not VULN_MODE:
            self._send(403, b"<h1>Forbidden</h1>\n")
            return
        argv = cgi_argv(query)
        if CLI_BUILD:
            out = evaluate(body) if argv else None
            if out is None or not out.startswith(b"Content-Type:"):
                self._send(500, b"<h1>Internal Server Error</h1>malformed header from script\n")
                return
            self._send(200, out.split(b"\r\n\r\n", 1)[1], "text/plain")
            return
        ini = ini_overrides(argv)
        if ini.get("cgi.force_redirect") != "0":
            self._send(200, b"<b>Security Alert!</b> The PHP CGI cannot be accessed directly.\n")
            return
        out = b""
        if ini.get("allow_url_include") in ("on", "1") and ini.get("auto_prepend_file") == "php://input":
            out = evaluate(body) or b""
        # php.exe then tries to run itself as the primary script.
        self._send(200, out + b"MZ\x90\x00 (php.exe parsed as script)\n")

    def do_GET(self):
        self._handle(b"")

    def do_HEAD(self):
        self._handle(b"")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(self.rfile.read(length) if length > 0 else b"")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
