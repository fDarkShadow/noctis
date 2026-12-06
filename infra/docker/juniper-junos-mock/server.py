#!/usr/bin/env python3
# Mock for Juniper Junos OS J-Web — CVE-2023-36845 (PHP external variable
# modification via PHPRC / LD_PRELOAD request parameters).
#
# JUNOS_MODE:
#   vuln           J-Web landing page; POST /?PHPRC=/dev/fd/0 with a php.ini body
#                  (allow_url_include=1 + auto_prepend_file="data://…;base64,…")
#                  evaluates the prepended `<?php echo '<m>'.(A*B); ?>` snippet;
#                  ?LD_PRELOAD=/tmp/<x> → FreeBSD runtime linker error
#   vuln_ldpreload J-Web whose php.ini injection gives nothing back, only the
#                  LD_PRELOAD linker error (exercises the QoD 75 fallback)
#   patched        J-Web that ignores PHPRC / LD_PRELOAD (plain login page)
#   echo           J-Web landing page that echoes the request line and body
#                  back in every reply (reflector — must stay clean)
#   generic_php    non-J-Web PHP site that prints PHP notices on every page and
#                  echoes the request (the old feed's FP — must stay clean)
#
# Only the inert arithmetic snippet the feed sends is "evaluated"; nothing else
# from the body is interpreted.
import base64
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JUNOS_MODE", "patched")

# Real J-Web landing page title (VulnCheck scanner fingerprint).
LOGIN_PAGE = (
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
    "<title>Log In - Juniper Web Device Manager</title>"
    "<link rel=\"shortcut icon\" href=\"/images/favicon.ico\"></head>"
    "<body><div id=\"jweb-login\">Juniper Networks J-Web</div>"
    "<form action=\"/\" method=\"post\" name=\"login\">"
    "<input type=\"text\" name=\"username\"><input type=\"password\" name=\"password\">"
    "</form></body></html>"
)

GENERIC_PHP_PAGE = (
    "<html><head><title>Welcome</title></head><body>"
    "<br />\n<b>Notice</b>:  Undefined variable: user in <b>/var/www/html/index.php</b> on line 4<br />\n"
    "<br />\n<b>Warning</b>:  session_start(): Cannot send session cookie in <b>/var/www/html/index.php</b> on line 2<br />\n"
    "<p>It works</p></body></html>"
)

PREPEND_RE = re.compile(r'auto_prepend_file\s*=\s*"?data://text/plain;base64,([A-Za-z0-9+/=]+)"?')
SNIPPET_RE = re.compile(r"^<\?php echo '([A-Za-z0-9]+)'\.\((\d+)\*(\d+)\); \?>$")
LD_RE = re.compile(r"LD_PRELOAD=([^&\s]+)")


def _prepend_output(body):
    """Evaluate the feed's inert snippet when the php.ini enables it."""
    if "allow_url_include=1" not in body:
        return ""
    m = PREPEND_RE.search(body)
    if not m:
        return ""
    try:
        code = base64.b64decode(m.group(1)).decode()
    except Exception:
        return ""
    s = SNIPPET_RE.match(code.strip())
    if not s:
        return ""
    return s.group(1) + str(int(s.group(2)) * int(s.group(3)))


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

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return ""
        return self.rfile.read(length).decode("utf-8", errors="replace")

    def _handle(self, body):
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        query = unquote(query)

        if MODE == "generic_php":
            self._send(200, GENERIC_PHP_PAGE + "<pre>" + self.requestline + "\n" + body + "</pre>")
            return
        if MODE == "echo":
            self._send(200, LOGIN_PAGE + "<!-- " + self.requestline + "\n" + body + " -->")
            return

        page = LOGIN_PAGE
        if MODE in ("vuln", "vuln_ldpreload"):
            ld = LD_RE.search(query)
            if ld:
                # appweb hands the parameter to php-cgi's environment; the
                # FreeBSD runtime linker refuses the missing library.
                self._send(200, 'ld-elf.so.1: Cannot open "%s"\n' % ld.group(1))
                return
            if MODE == "vuln" and "PHPRC=/dev/fd/0" in query:
                page = _prepend_output(body) + page
        self._send(200, page)

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/images/favicon.ico":
            if MODE == "generic_php":
                self._send(404, "Not found")
            else:
                self._send(200, b"\x00\x00\x01\x00", "image/x-icon")
            return
        self._handle("")

    def do_POST(self):
        self._handle(self._read_body())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
