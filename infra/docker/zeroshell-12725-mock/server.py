#!/usr/bin/env python3
# Mock for ZeroShell < 3.9.3 — CVE-2019-12725
# unauthenticated OS command injection in /cgi-bin/kerbynet via the `x509type`
# parameter of Section=NoAuthREQ&Action=x509view and the `User` parameter of
# Action=StartSessionSubmit.
#
# Modes (ZEROSHELL_MODE env):
#   vuln    — kerbynet builds `x509view '<x509type>'` / `checkuser '<User>'`;
#             the decoded value is handed to a tiny shell simulator: single
#             quotes are dropped, newlines separate commands, $() and
#             backticks are substituted, and only inert commands are honoured:
#             `echo`, `expr <int> + <int>` (output written into the page, as
#             the vulnerable CGI does) and `wget <http-url>` (fetches the URL,
#             discards the body — the OOB callback). Nothing else runs.
#   blind   — same as vuln, but command output is NOT put in the page. Only the
#             wget callback proves it.
#   user_only — only the StartSessionSubmit User parameter is injectable
#             (x509view returns a normal page): exercises the second branch.
#   patched — 3.9.3: values with quotes / control characters are rejected,
#             nothing is evaluated.
#   reflect — a "cheating" server that echoes the RAW value back without shell
#             evaluation. Proves the feed keys on execution, not reflection.
#   strip_reflect — reflects the value after stripping quotes and control
#             characters (a sanitising error page). Must stay clean.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZEROSHELL_MODE", "patched")

INDEX_PAGE = (
    "<html><head><title>ZeroShell</title></head><body>\n"
    "<frameset><frame src=\"/cgi-bin/kerbynet?Section=NoAuthREQ&Action=Render&Object=Login\">"
    "</frameset>\n</body></html>\n"
)
X509_VIEW = (
    "<html><head><title>ZeroShell X509 View</title></head><body>\n"
    "<pre class=\"x509\"></pre>\n</body></html>\n"
)
LOGIN_FAILED = (
    "<html><head><title>ZeroShell</title></head><body>\n"
    "<div class=\"login\">Access denied</div>\n</body></html>\n"
)


def _run_cmd(cmd):
    """Evaluate one (substitution-resolved) command. Only echo/expr produce
    output; `wget <url>` fetches the URL (OOB callback) and outputs nothing."""
    cmd = cmd.strip()
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    m = re.fullmatch(r"expr\s+(\d+)\s+\+\s+(\d+)", cmd)
    if m:
        return str(int(m.group(1)) + int(m.group(2)))
    if cmd.startswith("wget "):
        m = re.search(r"http://[^\s\"']+", cmd)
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


def sh_run(script_cmd, value):
    """Simulate `<script_cmd> '<value>'` in the kerbynet shell script: the
    first line is the legit command; every following line is a command."""
    line = "%s '%s'" % (script_cmd, value)
    out = []
    for segment in line.replace("'", "").split("\n")[1:]:
        res = _run_cmd(sh_subst(segment))
        if res:
            out.append(res)
    return "\n".join(out)


def unsafe(value):
    return bool(re.search(r"['\"\x00-\x1f`$;|&]", value))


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

    def _handle(self, script_cmd, value, page, injectable):
        if MODE == "reflect" and value:
            return "<!-- %s -->\n" % value + page
        if MODE == "strip_reflect" and value:
            return "<!-- %s -->\n" % re.sub(r"[^A-Za-z0-9 +]", "", value) + page
        if MODE == "patched" and unsafe(value):
            return LOGIN_FAILED
        if injectable and value:
            out = sh_run(script_cmd, value)
            if MODE != "blind" and out:
                return page.replace("</body>", out + "\n</body>")
        return page

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, INDEX_PAGE)
            return
        if url.path != "/cgi-bin/kerbynet":
            self._send(404, "Not found", "text/plain")
            return

        params = parse_qs(url.query, keep_blank_values=True)
        action = params.get("Action", [""])[0]
        section = params.get("Section", [""])[0]
        exec_mode = MODE in ("vuln", "blind", "user_only")

        if action == "x509view" and section == "NoAuthREQ":
            value = params.get("x509type", [""])[0]
            injectable = exec_mode and MODE != "user_only"
            self._send(200, self._handle("x509view", value, X509_VIEW, injectable))
        elif action == "StartSessionSubmit":
            value = params.get("User", [""])[0]
            self._send(200, self._handle("checkuser", value, LOGIN_FAILED, exec_mode))
        else:
            self._send(200, INDEX_PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
