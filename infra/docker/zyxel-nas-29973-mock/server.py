#!/usr/bin/env python3
# Mock for Zyxel NAS326 / NAS542 — CVE-2024-29973
# unauthenticated Python code injection in the `c0` field of
# POST /cmd,/simZysh/register_main/setCookie.
#
# Modes (ZYXELNAS_MODE env):
#   vuln    — the `c0` multipart field is matched against the public injection
#             shape `... None) and False or __import__("subprocess").check_output("<cmd>", shell=True)#`
#             and <cmd> goes to a tiny shell simulator: $() and backticks are
#             substituted, and only two inert commands are honoured: `echo`
#             (its output is returned in the reply, like the eval result on a
#             real device) and `wget ... http://<url>` (fetches the URL, discards
#             the body — the OOB callback). Nothing else runs.
#   blind   — same as vuln, but the eval result is NOT put in the reply. Only
#             the wget callback proves it.
#   patched — `c0` is never evaluated; a generic JSON error is returned.
#   reflect — a "cheating" device that echoes the RAW `c0` value back without
#             evaluation ($() stays intact). Proves the feed keys on a genuine
#             collapse, not on reflection.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import urllib.request
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZYXELNAS_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "blind")

SETCOOKIE = "/cmd,/simZysh/register_main/setCookie"
INJECTION = re.compile(
    r'None\) and False or __import__\("subprocess"\)\.check_output\("(?P<cmd>[^"]*)", shell=True\)#'
)
LOGIN_PAGE = (
    "<html><head><title>NAS326</title></head><body>\n"
    "<div id=\"zyxel-login\">ZyXEL NAS326 - Login</div>\n</body></html>\n"
)


def _run_cmd(cmd):
    cmd = cmd.strip()
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    if cmd.startswith("wget "):
        m = re.search(r"http://[^\s'\"]+", cmd)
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


def form_field(headers, body, name):
    ctype = headers.get("Content-Type", "")
    if "multipart/form-data" not in ctype:
        return None
    msg = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body
    )
    for part in msg.iter_parts():
        if part.get_param("name", header="content-disposition") == name:
            return part.get_payload(decode=True).decode("utf-8", "replace").rstrip("\r\n")
    return None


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
        if self.path in ("/", "/r51201,/desktop,/index.html"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        if self.path != SETCOOKIE:
            self._send(404, "Not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        c0 = form_field(self.headers, body, "c0") or ""

        if EXEC_MODE:
            m = INJECTION.search(c0)
            out = _run_cmd(sh_subst(m.group("cmd"))) if m else ""
            if MODE == "vuln" and out:
                # check_output returns bytes; the framework returns its repr.
                self._send(200, '{"zyshdata0":[], "result":"b\'%s\\\\n\'"}' % out, "application/json")
            else:
                self._send(200, '{"zyshdata0":[], "errno0":0}', "application/json")
        elif MODE == "reflect" and c0:
            self._send(200, '{"errmsg0":"unknown command: %s"}' % c0.replace('"', '\\"'), "application/json")
        else:
            self._send(200, '{"errno0":5, "errmsg0":"Permission denied"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
