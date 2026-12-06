#!/usr/bin/env python3
"""Open WebMail vacation.pl mock — CVE-2004-2284.

vacation.pl is installed in the Open WebMail CGI directory. A query string
without `=` reaches it as argv (split on `+`, each word URL-decoded and, under
Apache, shell-metacharacter-escaped). Before 2.32 20040629 the `-f <file>`
option was read with a two-argument Perl open(), so `-f<cmd>|` runs <cmd>
through the shell; the output is read as an ignore list and never printed.
The script never prints a CGI header, so the server always answers 500.

Modes (OPENWEBMAIL_MODE):
  vuln     — runs the -f command: `sleep N` blocks, wget/curl fetch their URL.
  patched  — 2.32 20040629+: the CGI guard sleeps 10 s and dies, no open().

Only the commands the noctis feed sends are emulated; nothing reaches a shell.
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENWEBMAIL_MODE", "patched")
SCRIPT = "/cgi-bin/openwebmail/vacation.pl"

ERROR_500 = (
    '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n'
    "<html><head>\n<title>500 Internal Server Error</title>\n</head><body>\n"
    "<h1>Internal Server Error</h1>\n"
    "<p>The server encountered an internal error or\nmisconfiguration and was "
    "unable to complete\nyour request.</p>\n</body></html>\n"
)


def run_command(cmd):
    """Emulate `sh -c '<cmd>'` for the feed's commands (comment after #)."""
    cmd = cmd.split("#", 1)[0].strip()
    m = re.fullmatch(r"sleep\s+(\d+)", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return
    m = re.match(r"(?:wget|curl)\b.*?(https?://\S+)", cmd)
    if m:
        try:
            urllib.request.urlopen(m.group(1), timeout=5).read()
        except Exception:
            pass


def vacation(argv):
    """Option loop of the vulnerable vacation.pl; dies on an unknown option."""
    while argv and argv[0].startswith("-"):
        opt = argv.pop(0)
        if opt.startswith("-f"):
            name = opt[2:] or (argv.pop(0) if argv else "")
            if name.rstrip().endswith("|"):  # 2-arg open(): pipe from a command
                run_command(name.rstrip()[:-1])
        elif re.match(r"-(?:[iIdj]|a|t|p)", opt):
            continue
        else:
            return  # die $usage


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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "vuln":
            # CGI argv: only when the query has no `=`; split on `+`, then decode.
            argv = [] if "=" in parts.query or not parts.query else [unquote(w) for w in parts.query.split("+")]
            vacation(argv)
        else:
            time.sleep(10)  # "This program should not be called as CGI!"
        self._send(500, ERROR_500)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
