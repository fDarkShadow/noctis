#!/usr/bin/env python3
"""GScripts.net DNS Tools (PHP Digger) mock — dig.php OS command injection
(OpenVAS NVT 2009/gb_gscripts_cve_2009_1361.nasl, EDB-8454,
CVE-2009-1916 `ns` / CVE-2009-1361 `host`).

The real dig.php runs
    system("dig @$ns $host $query_type");
with ns/host/query_type taken from the query string unescaped, and prints the
output inside the page.

GSCRIPTS_MODE
  vuln       ns and host are both pasted raw into the command line.
  vuln_host  ns is escapeshellarg()-quoted, host is still raw — only the
             `host` probe (CVE-2009-1361) can fire.
  patched    every argument is escapeshellarg()-quoted: nothing breaks out,
             and dig's error reflects the raw injected text (a reflector, to
             prove the proof needs real shell arithmetic).

The shell simulator splits the command line on `;` and `||` (|| runs the next
command only if the previous one failed) and knows three inert commands:
  dig ...                       -> dig error / version line
  echo NOCTIS$((<a>+<b>)) ...   -> prints NOCTIS<a+b> ...
  anything else                 -> "sh: 1: <cmd>: not found" (fails)
No subprocess / os.system / eval / file I/O.
"""
import html
import os
import re
import shlex
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("GSCRIPTS_MODE", "patched")
RAW_NS = MODE == "vuln"
RAW_HOST = MODE in ("vuln", "vuln_host")

ARITH = re.compile(r"\$\(\((\d+)\+(\d+)\)\)")
DIRS = ("", "/dns_tools", "/whois")

FORM = """<html><head><title>DNS Tools - PHP Digger</title></head><body>
<h2>DNS Tools :: Dig</h2>
<form action="dig.php" method="get">
Nameserver: <input name="ns"> Host: <input name="host">
Type: <select name="query_type"><option>A</option><option>NS</option><option>MX</option></select>
<input type="hidden" name="status" value="digging"><input type="submit" value="Dig">
</form>
<pre>%s</pre>
<p>Powered by GScripts.net</p></body></html>"""


def shellarg(s):
    return "'" + s.replace("'", "'\\''") + "'"


def run_one(cmd):
    """Return (stdout, ok) for one simple command."""
    try:
        words = shlex.split(cmd)
    except ValueError:
        words = cmd.split()
    if not words:
        return "", True
    if words[0] == "dig":
        if "-v" in words[1:] or "-h" in words[1:]:
            return "DiG 9.4.2-P2\n", True
        server = next((w for w in words[1:] if w.startswith("@")), "@127.0.0.1")[1:]
        if server != "127.0.0.1":
            return "dig: couldn't get address for '%s': not found\n" % server, False
        return ";; connection timed out; no servers could be reached\n", False
    if words[0] == "echo":
        out = " ".join(words[1:])
        out = ARITH.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), out)
        return out + "\n", True
    return "sh: 1: %s: not found\n" % words[0], False


def shell(line):
    """Tiny sh: `;` sequences, `||` runs the next command only on failure.
    Single-quoted strings are kept whole (no splitting inside them)."""
    tokens = re.findall(r"'(?:[^']|'\\'')*'|\|\||;|[^;|']+|\|", line)
    out, ok, skip, cur = "", True, False, ""
    for t in tokens + [";"]:
        if t in (";", "||"):
            if not skip:
                o, ok = run_one(cur)
                out += o
            cur = ""
            skip = t == "||" and ok
            if t == ";":
                skip = False
        else:
            cur += t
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
        u = urlsplit(self.path)
        if u.path not in tuple(d + "/dig.php" for d in DIRS):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(u.query, keep_blank_values=True)
        ns = q.get("ns", [""])[0]
        host = q.get("host", [""])[0]
        qtype = q.get("query_type", [""])[0]
        if not (ns or host):
            self._send(200, FORM % "")
            return
        line = "dig @%s %s %s" % (
            ns if RAW_NS else shellarg(ns),
            host if RAW_HOST else shellarg(host),
            shellarg(qtype),
        )
        self._send(200, FORM % html.escape(shell(line)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
