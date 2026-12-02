#!/usr/bin/env python3
# Mock for ZTE F460 / F660 — CVE-2014-2321
# unauthenticated web shell backdoor /web_shell_cmd.gch (posted `Cmd` runs as root).
#
# Modes (ZTE_F460_MODE env):
#   vuln    — GET shows the backdoor page; POST hands the decoded `Cmd` field to
#             a tiny shell simulator: $() and backticks are substituted
#             (collapsing to their output) and only the inert `echo` and
#             `expr <a> + <b>` commands produce output, printed in the page's result textarea.
#   noshell — firmware that execs `Cmd` directly (argv split, no /bin/sh):
#             $() is NOT substituted, `echo` prints its arguments verbatim,
#             `expr <a> + <b>` prints the sum. Exercises the expr fallback.
#   reflect — a "cheating" device: the page is exposed, but the RAW `Cmd`
#             value is echoed back without evaluation ($() stays intact).
#             Proves the feed keys on a genuine collapse, not on reflection.
#   patched — backdoor removed: /web_shell_cmd.gch answers 404.
#
# No subprocess / os.system / exec / eval / file I/O.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZTE_F460_MODE", "patched")
PAGE_EXPOSED = MODE in ("vuln", "noshell", "reflect")

HOME_PAGE = (
    "<html><head><title>F660</title></head><body>"
    "<form action=\"/\" method=\"post\">Username <input name=\"Username\">"
    "Password <input type=\"password\" name=\"Password\"></form>"
    "<p>Copyright &copy; 2014 ZTE Corporation. All rights reserved.</p></body></html>\n"
)


def shell_page(output):
    return (
        "<html><head><title>F660</title></head><body>"
        "<form action=\"/web_shell_cmd.gch\" method=\"post\">"
        "<p>please input shell command:</p>"
        "<input type=\"text\" name=\"Cmd\"><input type=\"hidden\" name=\"IF_ACTION\" value=\"apply\">"
        "<textarea name=\"CmdAck\" readonly>%s</textarea></form>"
        "<p>Copyright &copy; 2014 ZTE Corporation. All rights reserved.</p></body></html>\n"
        % html.escape(output)
    )


def _run_cmd(cmd):
    cmd = cmd.strip()
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    m = re.fullmatch(r"expr\s+(\d+)\s+\+\s+(\d+)", cmd)
    if m:
        return str(int(m.group(1)) + int(m.group(2)))
    return ""


def sh_subst(s):
    """Resolve $() then backticks, innermost first."""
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


class Handler(BaseHTTPRequestHandler):
    server_version = "Mini web server 1.0 ZTE corp 2005."
    sys_version = ""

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
        path = urlsplit(self.path).path
        if path == "/web_shell_cmd.gch" and PAGE_EXPOSED:
            self._send(200, shell_page(""))
        elif path == "/":
            self._send(200, HOME_PAGE)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(n).decode("latin1") if n else ""
        if path != "/web_shell_cmd.gch" or not PAGE_EXPOSED:
            self.do_GET()
            return
        cmd = parse_qs(data, keep_blank_values=True).get("Cmd", [""])[0]
        if MODE == "vuln":
            out = _run_cmd(sh_subst(cmd))
        elif MODE == "noshell":
            out = _run_cmd(cmd)
        else:  # reflect
            out = cmd
        self._send(200, shell_page(out))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
