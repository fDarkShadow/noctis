#!/usr/bin/env python3
"""Athena Web Registration mock — athenareg.php `pass` OS command injection (CVE-2004-1782).

athenareg.php pastes the `pass` request parameter unfiltered into a shell command
line and prints what the command wrote (BID 9349 / EDB-23513:
`athenareg.php?pass=%20;whoami`). The product's source is no longer available, so
the mock models the sink as a registration helper run through the shell:
    htpasswd -b /var/www/athena/.htpasswd guest <pass>

ATHENA_MODE
  vuln     <pass> is pasted raw: `;` ends htpasswd and starts a new command.
  patched  <pass> is escapeshellarg()-quoted: htpasswd stores the odd password
           and the page reflects the raw submitted value (a reflector, to prove
           the feed needs real shell arithmetic, not just the echoed request).

The shell simulator splits the line on `;`, drops a trailing `#` comment, and
knows three inert commands:
  htpasswd ...                    -> "Updating password for user guest"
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

VULN = os.environ.get("ATHENA_MODE", "patched") == "vuln"

PATHS = ("/athenareg.php", "/athena/athenareg.php")
EXPR = re.compile(r"`expr (\d+) \+ (\d+)`")

FORM = """<html><head><title>Athena Web Registration</title></head><body>
<h2>Athena Web Registration</h2>
<form method="get" action="athenareg.php">
User: <input name="user"> Password: <input type="password" name="pass">
<input type="submit" value="Register"></form>
</body></html>"""

RESULT = """<html><head><title>Athena Web Registration</title></head><body>
<h2>Registration for %s</h2>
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
    if words[0] == "htpasswd":
        return "Updating password for user guest\n"
    if words[0] == "echo":
        return EXPR.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), cmd[4:].strip()) + "\n"
    return "sh: 1: %s: not found\n" % words[0]


def shell(line):
    """Tiny sh: `;` sequences, unquoted `#` comments; single quotes kept whole."""
    parts = re.findall(r"(?:'(?:[^']|'\\'')*'|[^;'])+", line)
    out = []
    for p in parts:
        bare = re.sub(r"'(?:[^']|'\\'')*'", lambda q: "x" * len(q.group(0)), p)
        c = re.search(r"(?:^|\s)#", bare)
        if c:
            out.append(run_one(p[:c.start()]))
            break
        out.append(run_one(p))
    return "".join(out)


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
        q = parse_qs(u.query, keep_blank_values=True)
        if "pass" not in q:
            self._send(200, FORM)
            return
        p = q["pass"][0]
        line = "htpasswd -b /var/www/athena/.htpasswd guest %s" % (p if VULN else shellarg(p))
        self._send(200, RESULT % (html.escape(p), html.escape(shell(line))))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
