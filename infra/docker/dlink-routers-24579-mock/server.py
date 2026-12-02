#!/usr/bin/env python3
# Mock for D-Link DSL-2888A < AU_2.31_V1.1.47ae55 — CVE-2020-24577 .. 24581
# (Trustwave TWSL2020-011). Two chained bugs are modelled:
#   * authentication bypass: requesting /page/login/login_succ.html with any
#     `uid` cookie turns that cookie into an authenticated session
#     (the request the OpenVAS NVT 1.3.6.1.4.1.25623.1.0.117117 sends);
#   * hidden /cgi-bin/execute_cmd.cgi?timestamp=..&cmd=.. which runs `cmd` as
#     root for an authenticated session (CVE-2020-24581).
#
# Modes (DSL2888A_MODE env):
#   vuln    — both bugs. `cmd` goes to a tiny shell simulator that only honours
#             `echo` with $((a+b)) arithmetic expansion; anything else outputs
#             nothing.
#   bypass  — auth bypass works, but execute_cmd.cgi does NOT evaluate: it
#             reflects the raw `cmd` value ($((a+b)) left intact). Exercises the
#             QoD 75 branch and proves the QoD 97 branch keys on a real
#             evaluation, not on reflection.
#   patched — AU_2.31 behaviour: login_succ.html still answers with its
#             redirect script, but the cookie stays unauthenticated, so
#             /index.html and execute_cmd.cgi send the client back to the login.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DSL2888A_MODE", "patched")
BYPASS = MODE in ("vuln", "bypass")
AUTHED = set()

LOGIN_SUCC = (
    "<html><head><script type=\"text/javascript\">\n"
    "top.location.href = \"/index.html\";\n"
    "</script></head><body></body></html>\n"
)
TO_LOGIN = (
    "<html><head><script type=\"text/javascript\">\n"
    "top.location.href = \"/page/login/login.html\";\n"
    "</script></head><body></body></html>\n"
)
INDEX = (
    "<html><head><title>D-Link DSL-2888A</title></head><body>\n"
    "<div class=\"device\"><label id=\"index_Show_MacAddress\">00:11:22:33:44:55</label>\n"
    "<p>Click on the pencil icon to give the device a name to make it easy to identify</p>\n"
    "<div class=\"goto_icon\"><img src=\"/skin/gotosettings.png\"></div></div>\n"
    "</body></html>\n"
)


def sh_echo(cmd):
    """`echo <words>` with $((a+b)) arithmetic expansion; nothing else runs."""
    cmd = cmd.strip()
    if not (cmd == "echo" or cmd.startswith("echo ")):
        return ""
    arg = cmd[4:].strip()
    return re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
                  lambda m: str(int(m.group(1)) + int(m.group(2))), arg)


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

    def _uid(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        return c["uid"].value if "uid" in c else None

    def do_GET(self):
        url = urlsplit(self.path)
        uid = self._uid()
        authed = uid is not None and uid in AUTHED

        if url.path == "/page/login/login_succ.html":
            if BYPASS and uid:
                AUTHED.add(uid)
            self._send(200, LOGIN_SUCC)
        elif url.path in ("/", "/index.html"):
            self._send(200, INDEX if authed else TO_LOGIN)
        elif url.path == "/page/login/login.html":
            self._send(200, "<html><body><form>Password: <input type=\"password\" name=\"password\"></form></body></html>\n")
        elif url.path == "/cgi-bin/execute_cmd.cgi":
            if not authed:
                self._send(200, TO_LOGIN)
                return
            cmd = parse_qs(url.query, keep_blank_values=True).get("cmd", [""])[0]
            out = sh_echo(cmd) if MODE == "vuln" else cmd
            self._send(200, out + "\n", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
