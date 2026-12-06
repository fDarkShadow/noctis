#!/usr/bin/env python3
"""The Includer mock — includer.cgi template command execution (CVE-2005-0689).

The real includer.cgi (smarterscripts.com, 1.0/1.1) takes a template name from
its query string (template=<name>, or the whole query string) and opens it with
Perl's two-argument open(): `|<command>|` runs <command> through /bin/sh and
its output reaches the reply (Exploit-DB 862/922/923). Each template line is
printed as a JavaScript document.write("…") call.

INCLUDER_MODE
  vuln          the query string is URL-decoded; template=|cmd| and ?|cmd| both
                reach the shell.
  vuln_rawqs    the query string is used raw (never decoded), as EDB 922
                assumes: only the raw ?|cmd| request reaches the shell (the
                percent-encoded template= request names a missing file) —
                exercises the feed's second probe.
  patched       metacharacters are refused; the name is reflected raw in a
                document.write("Template … not found") line (a reflector, to
                prove the feed needs real shell arithmetic, not an echo).

The shell simulator expands ${IFS} to a space, splits on `;` and knows:
  echo <words>                    -> the words (`expr <a> - <b>` evaluated)
  anything else                   -> nothing ("sh: 1: …: not found" on stderr)
No subprocess / os.system / eval / file I/O.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("INCLUDER_MODE", "patched")
VULN = MODE in ("vuln", "vuln_rawqs")
DECODE = MODE != "vuln_rawqs"

SCRIPT = re.compile(r"^(?:/includer|/cgi-bin)/includer\.cgi$")
EXPR = re.compile(r"`expr (\d+) - (\d+)`")

TEMPLATES = {
    "default": ["<b>Welcome!</b>", "Powered by The Includer"],
}


def run_one(cmd):
    words = cmd.split()
    if not words or words[0] != "echo":
        return ""
    out = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), " ".join(words[1:]))
    return out + "\n"


def shell(line):
    line = line.replace("${IFS}", " ")
    return "".join(run_one(p) for p in line.split(";"))


def js(lines):
    return "".join('document.write("%s");\n' % l.replace('"', '\\"') for l in lines)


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
        path, _, query = self.path.partition("?")
        if not SCRIPT.match(path):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if DECODE:
            query = unquote(query)
        name = query[len("template="):] if query.startswith("template=") else query
        name = name or "default"
        if VULN and name.startswith("|") and name.endswith("|") and len(name) > 2:
            # open(T, "|cmd|"): a write pipe, the command writes straight to
            # the CGI's stdout — with a Perl < 5.6, ahead of the script's
            # still-buffered header (the case this mock reproduces).
            out = shell(name[1:-1])
            head, sep, body = out.partition("\n\n")
            if sep and head.lower().startswith("content-type:"):
                self._send(200, body + js([]), head.split(":", 1)[1].strip())
            else:
                self._send(500, "<html><body><h1>Internal Server Error</h1>"
                                "<p>malformed header from script</p></body></html>")
            return
        if name in TEMPLATES:
            self._send(200, js(TEMPLATES[name]), "text/javascript")
            return
        self._send(200, js(["Template %s not found" % name]), "text/javascript")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
