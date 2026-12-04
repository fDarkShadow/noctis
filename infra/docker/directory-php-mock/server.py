#!/usr/bin/env python3
"""Marcus S. Xenakis directory.php mock — `dir` OS command injection (CVE-2002-0434).

The real script lists a directory with
    exec("ls -la $dir", $lines, $rc);
where $dir is the `dir` request parameter pasted in unfiltered, and prints the
captured lines in the page (Bugtraq, 10 Mar 2002: `directory.php?dir=%3Bmore%20/etc/passwd`).

DIRPHP_MODE
  vuln     $dir is pasted raw: `;` ends `ls -la` and starts a new command.
  patched  $dir is escapeshellarg()-quoted: ls gets one odd file name and its
           error reflects the raw injected text (a reflector, to prove the
           feed needs real shell arithmetic, not just the echoed request).

The shell simulator splits the command line on `;` and knows three inert commands:
  ls ...                          -> a fixed directory listing / "cannot access" error
  echo NOCTIS`expr <a> + <b>`     -> prints NOCTIS<a+b>
  anything else                   -> "sh: 1: <cmd>: not found"
No subprocess / os.system / eval / file I/O.
"""
import html
import os
import re
import shlex
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("DIRPHP_MODE", "patched") == "vuln"

PATHS = ("/directory.php", "/cgi-bin/directory.php")
EXPR = re.compile(r"`expr (\d+) \+ (\d+)`")

LISTING = """total 24
drwxr-xr-x   3 www  www  4096 Mar  9 18:02 .
drwxr-xr-x  12 www  www  4096 Mar  1 11:40 ..
-rw-r--r--   1 www  www  3412 Feb 21 09:15 directory.php
-rw-r--r--   1 www  www  1820 Feb 21 09:15 index.html
drwxr-xr-x   2 www  www  4096 Mar  9 18:02 images
"""

PAGE = """<html><head><title>Directory Listing</title></head><body>
<h2>Directory: %s</h2>
<pre>%s</pre>
</body></html>"""


def shellarg(s):
    return "'" + s.replace("'", "'\\''") + "'"


def run_one(cmd):
    cmd = cmd.strip()
    if not cmd:
        return ""
    try:
        words = shlex.split(cmd)
    except ValueError:
        words = cmd.split()
    if words[0] == "ls":
        args = [w for w in words[1:] if not w.startswith("-")]
        if not args or args == ["."]:
            return LISTING
        return "ls: cannot access '%s': No such file or directory\n" % args[0]
    if words[0] == "echo":
        return EXPR.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), cmd[4:].strip()) + "\n"
    return "sh: 1: %s: not found\n" % words[0]


def shell(line):
    """Tiny sh: `;` sequences; single-quoted strings are kept whole."""
    parts = re.findall(r"(?:'(?:[^']|'\\'')*'|[^;'])+", line)
    return "".join(run_one(p) for p in parts)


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
        u = urlsplit(self.path)
        if u.path not in PATHS:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        d = parse_qs(u.query, keep_blank_values=True).get("dir", [""])[0]
        line = "ls -la %s" % (d if VULN else (shellarg(d) if d else ""))
        self._send(200, PAGE % (html.escape(d or "."), html.escape(shell(line))))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
