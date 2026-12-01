#!/usr/bin/env python3
# Mock for D-Link DSL-2750B — CVE-2016-20017
# unauthenticated OS command injection in /login.cgi via the `cli` parameter.
#
# Modes (DSL2750B_MODE env):
#   vuln    — the decoded `cli` value is handed to a tiny shell simulator:
#             quotes are dropped, `;` separates commands, $() and backticks are
#             substituted, and only two inert commands are honoured: `echo`
#             (its output is returned ahead of the login page, as the vulnerable
#             CGI does) and `wget <http-url>` (fetches the URL, discards the
#             body — this is the OOB callback; $() in the URL is
#             collapsed first, like a real shell). Nothing else runs.
#   blind   — same as vuln, but command output is NOT put in the page (firmware
#             that executes without echoing). Only the wget callback proves it.
#   patched — `cli` is never evaluated; the plain login page is returned.
#   reflect — a "cheating" device that echoes the RAW `cli` value back without
#             shell evaluation ($() stays intact). Proves the feed keys on a
#             genuine collapse, not on reflection.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DSL2750B_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "blind")

LOGIN_PAGE = (
    "<html><head><title>DSL-2750B</title></head><body>\n"
    "<form action=\"/login.cgi\" method=\"post\">Login: <input name=\"username\">"
    "<input type=\"password\" name=\"password\"></form>\n</body></html>\n"
)


def _run_cmd(cmd):
    """Evaluate one (substitution-resolved) command. Only `echo` produces
    output; `wget <url>` fetches the URL (OOB callback) and outputs nothing."""
    cmd = cmd.strip()
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    if cmd.startswith("wget "):
        m = re.search(r"http://[^\s']+", cmd)
        if m:
            try:
                urllib.request.urlopen(m.group(0), timeout=5).read()
            except Exception:
                pass
    return ""


def sh_subst(s):
    """Resolve $() then backticks, innermost first. $() collapses to ''."""
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    while guard < 200:
        m = re.search(r"`([^`]*)`", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    return s


def sh_run(cli):
    """Simulate `/usr/bin/cli '<cli>'`: the first segment is the legit CLI
    argument; every `;`-chained segment after it is a command."""
    out = []
    for segment in cli.replace("'", "").split(";")[1:]:
        res = _run_cmd(sh_subst(segment))
        if res:
            out.append(res)
    return "\n".join(out)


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
        url = urlsplit(self.path)
        if url.path != "/login.cgi":
            self._send(404, "Not found", "text/plain")
            return

        params = parse_qs(url.query, keep_blank_values=True)
        cli = params.get("cli", [""])[0]

        if EXEC_MODE and cli:
            out = sh_run(cli)
            if MODE == "vuln" and out:
                self._send(200, out + "\n" + LOGIN_PAGE)
            else:
                self._send(200, LOGIN_PAGE)
        elif MODE == "reflect" and cli:
            self._send(200, "<!-- cli %s -->\n" % cli + LOGIN_PAGE)
        else:
            self._send(200, LOGIN_PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
