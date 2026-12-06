#!/usr/bin/env python3
"""LiveZilla chat.php mock — CVE-2013-7034 (livezilla cookie unserialize()).

LIVEZILLA_MODE:
  vuln            5.1.2.0 with PHP display_errors on: a serialized object in the
                  livezilla cookie becomes __PHP_Incomplete_Class and the array
                  access in getCookieValue() prints the PHP fatal error (200).
  vuln_nodisplay  same flaw, display_errors off: the fatal error gives an empty 500.
  vuln_windows    same as vuln, PHP 7 "Uncaught Error" form with a Windows path.
  patched         5.1.2.1+: the livezilla cookie is never unserialized.
"""
import base64
import os
import re
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LIVEZILLA_MODE", "patched")
LZ_DIR = os.environ.get("LIVEZILLA_DIR", "/livezilla")

PAGE = (
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n<html><head>\n'
    '<META NAME="author" CONTENT="LiveZilla GmbH">\n'
    '<META NAME="Copyright" CONTENT="LiveZilla GmbH">\n'
    '<META NAME="generator" CONTENT="LiveZilla GmbH - http://www.livezilla.net">\n'
    "<title>Live Chat</title></head><body><div id=\"lz_chat_main\"></div></body></html>\n"
)

ERR_PHP5 = (
    "<br />\n<b>Fatal error</b>:  Cannot use object of type __PHP_Incomplete_Class as array "
    "in <b>/var/www/html{d}/_lib/functions.global.inc.php</b> on line <b>1303</b><br />\n"
)
ERR_PHP7_WIN = (
    "<br />\n<b>Fatal error</b>:  Uncaught Error: Cannot use object of type __PHP_Incomplete_Class as array "
    "in C:\\inetpub\\wwwroot{d}\\_lib\\functions.global.inc.php:1303\nStack trace:\n"
    "#0 C:\\inetpub\\wwwroot{d}\\_lib\\functions.external.inc.php(741): getCookieValue('userid')\n"
    "#1 C:\\inetpub\\wwwroot{d}\\chat.php(40): getSessionId()\n#2 {{main}}\n  thrown in "
    "<b>C:\\inetpub\\wwwroot{d}\\_lib\\functions.global.inc.php</b> on line <b>1303</b><br />\n"
)


def php_unserialize_kind(data):
    """Kind of the top-level value PHP's unserialize() would return: 'object',
    'array', 'scalar' or None (unserialize fails). Strict about lengths."""
    pos = [0]

    def take(pattern):
        m = re.compile(pattern, re.S).match(data, pos[0])
        if not m:
            raise ValueError
        pos[0] = m.end()
        return m

    def value():
        c = data[pos[0]:pos[0] + 2]
        if c == "N;":
            pos[0] += 2
            return "scalar"
        if c in ("b:", "i:", "d:"):
            take(r"[bid]:-?[0-9.E+]+;")
            return "scalar"
        if c == "s:":
            n = int(take(r's:(\d+):"').group(1))
            if data[pos[0] + n:pos[0] + n + 2] != '";':
                raise ValueError
            pos[0] += n + 2
            return "scalar"
        if c == "a:":
            n = int(take(r"a:(\d+):\{").group(1))
            members(n)
            return "array"
        if c == "O:":
            ln = int(take(r"O:(\d+):\"").group(1))
            name = data[pos[0]:pos[0] + ln]
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\\]*", name):
                raise ValueError
            pos[0] += ln
            n = int(take(r'":(\d+):\{').group(1))
            members(n)
            return "object"
        raise ValueError

    def members(n):
        for _ in range(n):
            value()
            value()
        take(r"\}")

    try:
        kind = value()
    except (ValueError, IndexError):
        return None
    return kind if pos[0] == len(data) else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self):
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        return jar["livezilla"].value if "livezilla" in jar else None

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path != LZ_DIR + "/chat.php":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        raw = self._cookie()
        if MODE != "patched" and raw is not None:
            try:
                decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("latin-1")
            except Exception:
                decoded = ""
            # A class chat.php does not define comes back as __PHP_Incomplete_Class:
            # isset($c_array["userid"]) on it is a fatal error.
            if php_unserialize_kind(decoded) == "object":
                if MODE == "vuln_nodisplay":
                    self._send(500, "")
                elif MODE == "vuln_windows":
                    self._send(200, ERR_PHP7_WIN.format(d=LZ_DIR.replace("/", "\\")))
                else:
                    self._send(200, ERR_PHP5.format(d=LZ_DIR))
                return
        self._send(200, PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
