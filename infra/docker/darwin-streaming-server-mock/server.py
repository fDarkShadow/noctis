#!/usr/bin/env python3
"""QuickTime / Darwin Streaming Administration Server mock — parse_xml.cgi
`filename` command execution (CVE-2003-0050).

The real admin server (streamingadminserver.pl, TCP 1220) serves parse_xml.cgi
at its web root. Darwin Streaming Server 4.1.2 chdir()s to the server root and
opens the `filename` parameter with Perl's two-argument open(HTMLFILE,
$filename): a value ending in `|` is run by /bin/sh as a read pipe and its
output is printed as the page. Perl errors (die) come back as the admin
server's 500 "Perl execution failed" page quoting the message.

DSS_MODE
  vuln          the pipe runs; the shell simulator below evaluates the command.
  vuln_noexpr   same, on a /bin/sh with $((…)) but no expr binary (exercises
                the feed's second probe).
  vuln_adminhtml  vulnerable script served under /AdminHTML only (Mac OS X
                Server layout), the web root answers 404.
  patched       fixed script: a filename outside [A-Za-z0-9_-./] is refused,
                and the error quotes it raw (a reflector, to prove the feed
                needs real shell arithmetic, not just the echoed request).

Shell simulator (split on `;`):
  true                           -> ""
  echo NOCTIS`expr <a> - <b>`    -> NOCTIS<a-b>   (unless vuln_noexpr)
  echo NOCTIS$((<a>-<b>))        -> NOCTIS<a-b>
  anything else                  -> "" ("sh: 1: <cmd>: not found" on stderr)
No subprocess / os.system / eval / file I/O.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("DSS_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noexpr", "vuln_adminhtml")
HAS_EXPR = MODE != "vuln_noexpr"
SCRIPT_PATHS = ("/AdminHTML/parse_xml.cgi",) if MODE == "vuln_adminhtml" else (
    "/parse_xml.cgi", "/AdminHTML/parse_xml.cgi")

SERVER = "DSS 4.1 Admin Server/1.0"
EXPR = re.compile(r"`expr (\d+) - (\d+)`")
ARITH = re.compile(r"\$\(\((\d+)-(\d+)\)\)")
SAFE = re.compile(r"^[A-Za-z0-9_\-./]*$")

FRAMESET = """<html><head><title>QuickTime Streaming Server Admin</title></head>
<frameset rows="60,*"><frame src="parse_xml.cgi?filename=top.html">
<frame src="parse_xml.cgi?filename=login.html"></frameset></html>
"""


def run_one(cmd):
    cmd = cmd.strip()
    if not cmd:
        return ""
    words = cmd.split()
    if words[0] == "echo":
        out = cmd[4:].strip()
        if HAS_EXPR:
            out = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), out)
        else:
            out = EXPR.sub("", out)  # "sh: 1: expr: not found" on stderr
        out = ARITH.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), out)
        return out + "\n"
    return ""  # `true`, or "sh: 1: <cmd>: not found" on stderr


def shell(line):
    return "".join(run_one(p) for p in line.split(";"))


def params(qs):
    out = {}
    for pair in qs.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            out[unquote_plus(k)] = unquote_plus(v)
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, reason, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return SERVER

    def _perl_error(self, msg):
        self._send(500, "Perl execution failed",
                   "<html><body>\n<h1>Error - Perl execution failed</h1>\n"
                   "<pre>%s at parse_xml.cgi line 1689.\n</pre>\n</body></html>\n" % msg)

    def _cgi(self, qs):
        filename = params(qs).get("filename", "")
        if not VULN and not SAFE.match(filename):
            # The real fixed script says "Can't access HTML file!" without the
            # name; quoting it here makes the mock a stricter reflector.
            self._perl_error("Can't access HTML file '%s'!" % filename)
            return
        if filename in ("", "frameset.html"):
            self._send(200, "OK", FRAMESET)
            return
        if VULN and filename.endswith("|"):
            # open(HTMLFILE, "<cmd>|") -> sh -c "<cmd>"; output printed as the page
            self._send(200, "OK", shell(filename[:-1]))
            return
        self._perl_error("Can't open HTML file '%s'!" % filename)

    def do_GET(self):
        path, _, qs = self.path.partition("?")
        if path in SCRIPT_PATHS:
            self._cgi(qs)
        elif path == "/" and "/parse_xml.cgi" in SCRIPT_PATHS:
            self._send(200, "OK", FRAMESET)
        else:
            self._send(404, "File not found",
                       "<html><body>\n<h1>Error - File not found</h1>\n</body></html>\n")

    def do_POST(self):
        path = self.path.partition("?")[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        if path in SCRIPT_PATHS:
            self._cgi(body)
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
