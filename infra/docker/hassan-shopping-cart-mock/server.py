#!/usr/bin/env python3
"""Hassan Consulting Shopping Cart mock — shop.pl `page` command execution (CVE-2001-0985).

The real shop.pl takes the page name from PATH_INFO (shop.pl/page=<name>) and
opens it with Perl's two-argument open(PAGE, "pages/$page"): a name ending in
`|` is run by /bin/sh as a read pipe and its output is printed in the page
(Exploit-DB 21104: GET /cgi-local/shop.pl/page=;<command>|).

HASSAN_MODE
  vuln          the pipe runs: `;` ends the "pages/" prefix, the shell
                simulator below evaluates the command line.
  vuln_noexpr   same, on a system whose /bin/sh has $((…)) but no expr binary
                (exercises the feed's second probe).
  patched       metacharacters are refused: the page name is reflected raw in
                a "Page not found" error (a reflector, to prove the feed needs
                real shell arithmetic, not just the echoed request).

The shell simulator splits the command line on `;` and knows:
  pages/                         -> "sh: 1: pages/: Permission denied"
  echo NOCTIS`expr <a> - <b>`    -> NOCTIS<a-b>   (unless vuln_noexpr)
  echo NOCTIS$((<a>-<b>))        -> NOCTIS<a-b>
  cat shop.pl                    -> the script's source
  anything else                  -> "sh: 1: <cmd>: not found"
No subprocess / os.system / eval / file I/O.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("HASSAN_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexpr")
HAS_EXPR = MODE != "vuln_noexpr"

SCRIPT = re.compile(r"^(?:/cgi-local|/cgi-bin)/shop\.pl(/.*)?$")
EXPR = re.compile(r"`expr (\d+) - (\d+)`")
ARITH = re.compile(r"\$\(\((\d+)-(\d+)\)\)")

SOURCE = """#!/usr/bin/perl
# Shopping Cart v1.18 (c) Hassan Consulting
require "shop.cfg";
...
"""

PAGE = """<html><head><title>Hassan Consulting Shopping Cart</title></head>
<body bgcolor="#FFFFFF">
<h2>Online Store</h2>
%s
<hr><font size="1">Shopping Cart by Hassan Consulting</font>
</body></html>"""

CATALOG = "<p>Welcome to our store. <a href=\"shop.pl/page=catalog.html\">Browse the catalog</a></p>"


def run_one(cmd):
    cmd = cmd.strip()
    if not cmd:
        return ""
    words = cmd.split()
    if words[0] == "pages/":
        return ""  # stderr only: "sh: 1: pages/: Permission denied"
    if words[0] == "echo":
        out = cmd[4:].strip()
        if HAS_EXPR:
            out = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), out)
        else:
            out = EXPR.sub("", out)  # "sh: 1: expr: not found" on stderr
        out = ARITH.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), out)
        return out + "\n"
    if words[:2] == ["cat", "shop.pl"]:
        return SOURCE
    return ""  # "sh: 1: <cmd>: not found" on stderr


def shell(line):
    return "".join(run_one(p) for p in line.split(";"))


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
        path = unquote(self.path.split("?", 1)[0])  # PATH_INFO arrives decoded
        m = SCRIPT.match(path)
        if not m:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        info = m.group(1) or ""
        if not info.startswith("/page="):
            self._send(200, PAGE % CATALOG)
            return
        page = info[len("/page="):]
        if VULN and page.endswith("|"):
            # open(PAGE, "pages/$page") -> sh -c "pages/<page without |>"
            self._send(200, PAGE % ("<pre>%s</pre>" % shell("pages/" + page[:-1])))
            return
        if page == "catalog.html":
            self._send(200, PAGE % "<p>Catalog: no products yet.</p>")
            return
        # Fixed script: the name is refused and echoed back unescaped.
        self._send(200, PAGE % ("<p>Page not found: %s</p>" % page))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
