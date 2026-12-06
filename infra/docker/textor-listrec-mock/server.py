#!/usr/bin/env python3
"""Textor Webmasters listrec.pl mock — TEMPLATE command execution (CVE-2001-0997).

The real listrec.pl hands its TEMPLATE parameter to the shell unfiltered
(CERT VU#711491); the advisory's request is
GET /cgi-bin/common/listrec.pl?APP=qmh-news&TEMPLATE=;ls|
— a Perl two-argument open() of "templates/$TEMPLATE": a value ending in `|`
is run by /bin/sh as a read pipe and its output is printed in the page.

LISTREC_MODE
  vuln          the pipe runs: `;` ends the "templates/" prefix, the shell
                simulator below evaluates the command line.
  vuln_noexpr   same, on a system whose /bin/sh has $((…)) but no expr binary
                (exercises the feed's second probe).
  patched       metacharacters are refused: the value is reflected raw in a
                "Template not found" error (a reflector, to prove the feed
                needs real shell arithmetic, not just the echoed request).

The shell simulator splits the command line on `;` and knows:
  templates/                     -> (stderr only: Permission denied)
  echo NOCTIS`expr <a> - <b>`    -> NOCTIS<a-b>   (unless vuln_noexpr)
  echo NOCTIS$((<a>-<b>))        -> NOCTIS<a-b>
  ls /etc                        -> a short listing holding resolv.conf
  anything else                  -> (stderr only: not found)
No subprocess / os.system / eval / file I/O.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("LISTREC_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexpr")
HAS_EXPR = MODE != "vuln_noexpr"

SCRIPT = re.compile(r"^/cgi-bin/common/listrec\.pl$")
EXPR = re.compile(r"`expr (\d+) - (\d+)`")
ARITH = re.compile(r"\$\(\((\d+)-(\d+)\)\)")

PAGE = """<html><head><title>Record listing</title></head>
<body bgcolor="#FFFFFF">
<h2>%s</h2>
%s
<hr><font size="1">listrec.pl - Textor Webmasters Ltd</font>
</body></html>"""


def run_one(cmd):
    cmd = cmd.strip()
    if not cmd:
        return ""
    words = cmd.split()
    if words[0] == "templates/":
        return ""
    if words[0] == "echo":
        out = cmd[4:].strip()
        if HAS_EXPR:
            out = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), out)
        else:
            out = EXPR.sub("", out)
        out = ARITH.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), out)
        return out + "\n"
    if words == ["ls", "/etc"]:
        return "hosts\npasswd\nresolv.conf\n"
    return ""


def shell(line):
    return "".join(run_one(p) for p in line.split(";"))


def query_params(qs):
    out = {}
    for pair in qs.split("&"):
        if not pair:
            continue
        k, _, v = pair.partition("=")
        out[unquote_plus(k)] = unquote_plus(v)
    return out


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
        path, _, qs = self.path.partition("?")
        if not SCRIPT.match(path):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        params = query_params(qs)
        app = params.get("APP", "")
        template = params.get("TEMPLATE", "")
        if not template:
            self._send(200, PAGE % (app or "listrec", "<p>No records.</p>"))
            return
        if VULN and template.endswith("|"):
            # open(T, "templates/$TEMPLATE") -> sh -c "templates/<value without |>"
            out = shell("templates/" + template[:-1])
            self._send(200, PAGE % (app, "<pre>%s</pre>" % out))
            return
        # Fixed script: the value is refused and echoed back unescaped.
        self._send(200, PAGE % (app, "<p>Template not found: %s</p>" % template))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
