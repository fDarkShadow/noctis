#!/usr/bin/env python3
"""Mock for CVE-2023-26613 — D-Link DIR-823G /EXCU_SHELL unauthenticated RCE.
Ported from OpenVAS NASL 2023/dlink/gb_dlink_dir_rce_vuln_jun23_active.nasl (GPL-2.0-only).

Modes (DIR823G_MODE):
  vuln          /EXCU_SHELL runs the Command1 header through a shell (emulated:
                `echo` with $((A*B)) expansion, `expr A + B`, `cat /etc/passwd`)
  vuln_noshell  /EXCU_SHELL runs Command1 without a shell: `$((...))` stays literal,
                `expr A + B` still prints the sum
  patched       /EXCU_SHELL removed → 404
  reflect       /EXCU_SHELL answers 200 and reflects the request headers verbatim
                (never executes anything) — false-positive guard
No real command is ever executed by this mock.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DIR823G_MODE", "patched")

PASSWD = "root:$1$abcd$deadbeef:0:0:root:/:/bin/sh\nnobody:x:0:0:nobody:/:/bin/false\n"
ECHO_ARITH = re.compile(r"^echo (\w*)\$\(\((\d+)\*(\d+)\)\)$")
EXPR_ADD = re.compile(r"^expr (\d+) \+ (\d+)$")


def run(cmd, shell):
    cmd = cmd.strip()
    m = ECHO_ARITH.match(cmd)
    if m:
        if shell:
            return "%s%d\n" % (m.group(1), int(m.group(2)) * int(m.group(3)))
        return cmd[len("echo "):] + "\n"
    m = EXPR_ADD.match(cmd)
    if m:
        return "%d\n" % (int(m.group(1)) + int(m.group(2)))
    if cmd == "cat /etc/passwd":
        return PASSWD
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/EXCU_SHELL" or MODE == "patched":
            self._send(404, "Not found")
            return
        if MODE == "reflect":
            self._send(200, "".join("%s: %s\n" % (k, v) for k, v in self.headers.items()))
            return
        cmd = self.headers.get("Command1")
        if MODE in ("vuln", "vuln_noshell") and cmd and self.headers.get("Confirm1") == "apply":
            self._send(200, run(cmd, MODE == "vuln"))
        else:
            self._send(200, "")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
