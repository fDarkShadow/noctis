#!/usr/bin/env python3
# Mock for D-Link DNS-320 ShareCenter NAS — CVE-2019-16057
# unauthenticated OS command injection in /cgi-bin/login_mgr.cgi via the `port`
# parameter of the hidden "SSL Login" feature (ssl=1).
#
# Modes (DNS320_MODE env):
#   vuln    — with cmd=login and ssl=1, the decoded `port` value is handed to a
#             tiny shell simulator: everything after a `|` is a command; `&`
#             separates commands; $() and backticks are substituted; only the
#             inert `echo` builtin produces output. The command output is
#             returned ahead of the login XML, as the vulnerable CGI does.
#             `echo NOCTIS$()<tok>` therefore yields the joined NOCTIS<tok>.
#   patched — the `port` value is never evaluated; the normal login-failure XML
#             is returned (firmware >= 2.06 ignores/validates the port).
#   reflect — a "cheating" device that echoes the RAW `port` value back without
#             shell evaluation ($() stays intact). Proves the feed keys on a
#             genuine collapse, not on reflection.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DNS320_MODE", "patched")
VULN_MODE = MODE == "vuln"
REFLECT_MODE = MODE == "reflect"

LOGIN_FAIL_XML = (
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<config>\n  <res>0</res>\n  <msg>Login failed</msg>\n</config>\n"
)


def _run_cmd(cmd):
    """Evaluate one (substitution-resolved) command. Only the inert `echo`
    builtin is honoured; anything else yields empty output."""
    cmd = cmd.strip()
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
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


def sh_run(line):
    """Simulate `<ssl helper> <port>`: output of every command after a pipe."""
    if "|" not in line:
        return ""
    out = []
    for segment in line.split("|")[1:]:
        for cmd in segment.split("&"):
            res = _run_cmd(sh_subst(cmd))
            if res:
                out.append(res)
    return "\n".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/cgi-bin/login_mgr.cgi":
            self._send(404, "Not found", "text/plain")
            return

        params = parse_qs(url.query, keep_blank_values=True)
        cmd = params.get("cmd", [""])[0]
        ssl = params.get("ssl", [""])[0]
        port = params.get("port", [""])[0]

        if cmd != "login":
            self._send(200, LOGIN_FAIL_XML)
            return

        if VULN_MODE and ssl == "1":
            out = sh_run(port)
            self._send(200, (out + "\n" if out else "") + LOGIN_FAIL_XML)
        elif REFLECT_MODE and ssl == "1":
            self._send(200, "<!-- ssl_port %s -->\n" % port + LOGIN_FAIL_XML)
        else:
            self._send(200, LOGIN_FAIL_XML)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
