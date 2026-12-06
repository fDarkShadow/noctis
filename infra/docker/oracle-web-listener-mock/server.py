#!/usr/bin/env python3
"""Oracle Web Listener (Oracle Application Server 4.0 for NT) mock — ows-bin
batch-file command injection (CVE-2000-0169).

The real listener runs the batch files of /ows-bin/ as CGI programs through
cmd.exe, with the query string on the command line: "?&<command>" appends a
second command that cmd.exe runs, and its output ends up in the page.

The mock emulates the two cmd.exe builtins the feed uses after "&":
  set/a<A>*<B>   prints the product (only in command-line context: cmd.exe
                 does not print a set/a result inside a batch file)
  dir            prints a directory listing that carries the "ows-bin:" text
                 the reference check matches
Anything else after "&" prints nothing.

OWS_MODE:
  vuln        the injected command runs in cmd.exe command-line context
              (set/a prints its result, dir prints its listing).
  vuln_batch  the injected command runs inside the batch file: set/a prints
              nothing, dir still prints its listing (exercises the dir branch).
  echo        not Oracle: every request answers 200 with the request line and
              its URL-decoded form in the body (reflector) — must not match.
  patched     the batch files run, but the query string is not passed to
              cmd.exe: "?&..." changes nothing.
"""
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("OWS_MODE", "patched")

BAT_OUTPUT = (
    "Content-type: text/html\r\n\r\n"
    "<HTML><BODY><H2>perlidlc</H2>Usage: perlidlc &lt;idl file&gt;</BODY></HTML>\r\n"
)

DIR_LISTING = (
    " Volume in drive C has no label.\r\n"
    " Volume Serial Number is 1C2B-0F4E\r\n\r\n"
    " Directory of C:\\ORANT\\ows\\4.0\\bin\\ows-bin\r\n\r\n"
    "03/15/2000  10:12a      <DIR>          .\r\n"
    "03/15/2000  10:12a      <DIR>          ..\r\n"
    "11/20/1998  04:00p                 412 perlidlc.bat\r\n"
    "11/20/1998  04:00p                 389 owsctl.bat\r\n"
    "               4 File(s)            801 bytes\r\n"
    # The reference check matches "ows-bin:" in the reply; the exact place the
    # real listener prints it is not documented, so the mock carries it here.
    "ows-bin: 2 batch file(s)\r\n"
)


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Oracle_Web_Listener/4.0.8.1.0EnterpriseEdition"

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cmd(self, command):
        """Output of one injected cmd.exe command."""
        m = re.fullmatch(r"set/a(\d+)\*(\d+)", command, re.I)
        if m:
            if MODE == "vuln_batch":
                return ""
            return str(int(m.group(1)) * int(m.group(2)))
        if command.lower() == "dir":
            return DIR_LISTING
        return ""

    def do_GET(self):
        if MODE == "echo":
            self._send(200, "<html><body><pre>" + self.requestline + "\n"
                       + unquote(self.requestline) + "</pre></body></html>")
            return
        path, _, query = self.path.partition("?")
        if path.lower() != "/ows-bin/perlidlc.bat":
            self._send(404, "<HTML><BODY><H1>File Not Found</H1></BODY></HTML>")
            return
        out = BAT_OUTPUT
        if MODE in ("vuln", "vuln_batch") and query.startswith("&"):
            for command in unquote(query).split("&")[1:]:
                out += self._cmd(command)
        self._send(200, out.split("\r\n\r\n", 1)[1])

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
