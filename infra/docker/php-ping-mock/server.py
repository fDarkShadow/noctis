#!/usr/bin/env python3
"""php-ping (php-ping.php) mock — `count` OS command injection (CVE-2006-0475).

The real script runs the ping command through system() with the `host` field
filtered (preg_replace) but the `count` field pasted in unfiltered, and prints
the command output in the page.

PHPPING_MODE
  vuln     $count is pasted raw: `&` ends `ping` and starts a new command.
  patched  $count must be a plain integer; anything else is rejected with an
           error page that reflects the raw value (a reflector, to prove the
           feed needs real shell arithmetic, not just the echoed request).

The shell simulator splits the command line on `&` and knows two inert commands:
  ping ...                          -> a fixed ping transcript
  echo NOCTIS`expr <a> + <b>`       -> prints NOCTIS<a+b>
  anything else                     -> "sh: 1: <cmd>: not found"
No subprocess / os.system / eval / file I/O.
"""
import html
import os
import re
import shlex
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("PHPPING_MODE", "patched") == "vuln"

PATHS = ("/php-ping.php", "/php-ping/php-ping.php", "/ping/php-ping.php")
EXPR = re.compile(r"`expr (\d+) \+ (\d+)`")

PING = """PING 127.0.0.1 (127.0.0.1): 56 data bytes
64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.041 ms

--- 127.0.0.1 ping statistics ---
1 packets transmitted, 1 packets received, 0% packet loss
"""

PAGE = """<html><head><title>PHP Ping</title></head><body>
<h2>PHP Ping</h2>
<form method="get" action="php-ping.php">Host <input name="host"> Count <input name="count"> <input type="submit" name="submit" value="Ping!"></form>
<pre>%s</pre>
</body></html>"""


def run_one(cmd):
    cmd = cmd.strip()
    if not cmd:
        return ""
    try:
        words = shlex.split(cmd)
    except ValueError:
        words = cmd.split()
    if words[0] == "ping":
        return PING
    if words[0] == "echo":
        return EXPR.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), cmd[4:].strip()) + "\n"
    return "sh: 1: %s: not found\n" % words[0]


def shell(line):
    return "".join(run_one(p) for p in line.split("&"))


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
        if "count" not in q:
            self._send(200, PAGE % "")
            return
        count = q["count"][0]
        if not VULN and not re.fullmatch(r"\d{1,3}", count):
            self._send(200, PAGE % html.escape("Invalid count: %s" % count))
            return
        self._send(200, PAGE % html.escape(shell("ping -c %s 127.0.0.1" % count)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
