#!/usr/bin/env python3
"""Limbo CMS mock — index2.php _SERVER[REMOTE_ADDR] eval injection (CVE-2005-4317).

Limbo CMS <= 1.0.4.2 lets a `_SERVER[REMOTE_ADDR]` request parameter overwrite
$_SERVER when register_globals is off. index2.php?option=wrapper reaches
classes/adodbt/read_table.php, which runs for each row
    eval("if (\$id > 1 && \$ip == '" . <REMOTE_ADDR> . "') { \$f = true; } else { \$f = false; }");
so `'.<expr>.'` closes the string literal and evaluates <expr>.

Modes (LIMBO_MODE):
  vuln     evaluates the injected exit('NOCTIS'.(a*b)) like PHP would (prints
           the string, ends the script); any other value that breaks out of
           the literal gives a PHP parse error.
  magicq   vulnerable code, but magic_quotes_gpc is on: `'` arrives as `\\'`
           and stays inside the literal, so nothing runs (normal page).
  reflect  the stats module prints the overwritten REMOTE_ADDR unescaped,
           never evaluates it (FP trap: the operands are reflected).
  patched  $_SERVER cannot be overwritten from the request (normal page).

LIMBO_DIR sets the install directory (default "" = web root). Only the
expression the noctis feed sends is emulated; nothing reaches a real PHP
interpreter.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("LIMBO_MODE", "patched")
BASE = os.environ.get("LIMBO_DIR", "")

INJECT = re.compile(r"""^'\.exit\((['"])NOCTIS\1\.\((\d+)\*(\d+)\)\)\.'$""")

PAGE = ("<html>\n<head>\n<title>Limbo - Site Administration</title>\n"
        "<meta name=\"Generator\" content=\"Limbo CMS 1.0.4.2\" />\n</head>\n"
        "<body>\n%s\n<div class=\"footer\">Powered by Limbo CMS</div>\n</body>\n</html>\n")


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

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != BASE + "/index2.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(url.query, keep_blank_values=True)
        ip = q.get("_SERVER[REMOTE_ADDR]", [None])[0]
        wrapper = q.get("option", [""])[0] == "wrapper"
        if ip is None or MODE == "patched":
            self._send(200, PAGE % "<div class=\"wrapper\"><iframe src=\"about:blank\"></iframe></div>")
            return
        if MODE == "reflect":
            self._send(200, PAGE % ("<div class=\"stats\">Your IP: %s</div>" % ip))
            return
        if MODE == "magicq" or not wrapper:
            # \' keeps the payload inside the literal: a plain comparison.
            self._send(200, PAGE % "<div class=\"wrapper\"><iframe src=\"about:blank\"></iframe></div>")
            return
        m = INJECT.match(ip)
        if m:
            self._send(200, "NOCTIS%d" % (int(m.group(2)) * int(m.group(3))))
        elif "'" in ip:
            self._send(200, "<br />\n<b>Parse error</b>:  syntax error, unexpected T_STRING in "
                            "<b>/var/www/limbo/classes/adodbt/read_table.php(138) : eval()'d code</b>"
                            " on line <b>1</b><br />\n")
        else:
            self._send(200, PAGE % "<div class=\"wrapper\"><iframe src=\"about:blank\"></iframe></div>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
