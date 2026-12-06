#!/usr/bin/env python3
# Mock for CVE-2002-2029 — PHP.EXE as a CGI under Apache on Windows.
#
# The PHP 4 Windows install notes suggested `ScriptAlias /php/ "c:/php/"` plus
# `Action application/x-httpd-php "/php/php.exe"`, which also lets anyone call
# the interpreter directly: Apache turns a query string without "=" into
# php.exe's command line, so /php/php.exe?c:\winnt\win.ini makes php.exe parse
# that file. A file without "<?" is printed verbatim, which discloses any file
# the Apache account can read. The mock emulates that on a fake C: drive.
#
# PHPEXE_MODE
#   vuln    : php.exe (PHP 4.0.6) prints the named file, or the PHP 4 CGI
#             "No input file specified." for a missing one.
#   patched : cgi.force_redirect is on:
#             a direct call answers "Security Alert! The PHP CGI cannot be
#             accessed directly." whatever the query.
#   blanket : a tarpit returning win.ini for every request — the absent-file
#             control must suppress it.
# PHPEXE_OS   windows (default) | winnt | bootini — which file exists.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PHPEXE_MODE", "patched")
OS = os.environ.get("PHPEXE_OS", "windows")

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    "[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Microsoft Windows 2000 Server\" /fastdetect\r\n"
)
FILES = {"winnt": {"c:/winnt/win.ini": WIN_INI}, "bootini": {"c:/boot.ini": BOOT_INI}}.get(
    OS, {"c:/windows/win.ini": WIN_INI}
)

SERVER = "Apache/1.3.22 (Win32)"
INDEX = "<html><head><title>Test Page for Apache Installation</title></head><body>It works</body></html>\r\n"
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\r\n"
SECURITY_ALERT = (
    "<html><head><title>Security Alert! The PHP CGI cannot be accessed directly.</title></head>\n"
    "<body><h1>Security Alert! The PHP CGI cannot be accessed directly.</h1>\n"
    "<p>This PHP CGI binary was compiled with force-cgi-redirect enabled.</p></body></html>\n"
)


def normalise(arg):
    """Windows path from php.exe's argv[1]: "\\" or "/" separators, any case."""
    p = arg.replace("\\", "/").lower()
    parts = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if len(parts) > 1:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = SERVER

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html", php=False):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        if php:
            self.send_header("X-Powered-By", "PHP/4.0.6")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "blanket":
            return self._send(200, WIN_INI, "text/plain")
        path, _, query = self.path.partition("?")
        path = unquote(path)
        if path in ("/", "/index.html"):
            return self._send(200, INDEX)
        if path.lower() == "/php/php.exe":
            if MODE != "vuln":
                return self._send(200, SECURITY_ALERT, php=True)
            # Apache: a query without "=" becomes argv, split on "+", unescaped.
            argv = [unquote(a) for a in query.split("+")] if query and "=" not in query else []
            if not argv:
                return self._send(200, "No input file specified.\n", php=True)
            target = normalise(argv[0])
            if target in FILES:
                return self._send(200, FILES[target], php=True)
            return self._send(200, "No input file specified.\n", php=True)
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
