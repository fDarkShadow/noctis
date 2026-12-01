#!/usr/bin/env python3
# Mock for D-Link DNS/DNR NAS /cgi-bin/nas_sharing.cgi — hard-coded `messagebus`
# backdoor account (CVE-2024-3272) + base64 `system` command injection
# (CVE-2024-3273).
#
# Modes (DLINK_NAS_MODE env):
#   vuln    — user=messagebus with an empty passwd is accepted; for cmd=15 the
#             `system` parameter is base64-decoded and evaluated by a tiny shell
#             simulator (TAB/space word splitting, $() substitution, inert
#             `echo` builtin), and the output is appended after the XML, as on a
#             real device.
#   patched — non-affected device: the backdoor login is refused (<auth_state>0</auth_state>);
#             `system` is never decoded or evaluated.
#   reflect — a "cheating" device that accepts the login but echoes the DECODED
#             `system` value back without evaluating it ($() stays intact). Used
#             to prove the detection keys on genuine shell collapse.
import base64
import binascii
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DLINK_NAS_MODE", "patched")


def _run_cmd(cmd):
    """Run one command: only the inert `echo` builtin is honoured. Arguments are
    split on TAB or space, like a shell."""
    words = re.split(r"[ \t]+", cmd.strip())
    if words and words[0] == "echo":
        return " ".join(w for w in words[1:] if w)
    return ""


def sh_eval(s):
    """Resolve $() innermost-first (an empty $() collapses to ''), then run."""
    for _ in range(100):
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(m.group(1)) + s[m.end():]
    return _run_cmd(s)


XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<config>\n'
    "<auth_state>%d</auth_state>\n</config>\n"
)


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
        if url.path != "/cgi-bin/nas_sharing.cgi":
            self._send(404, "Not found", "text/plain")
            return
        q = parse_qs(url.query, keep_blank_values=True)
        user = q.get("user", [""])[0]
        passwd = q.get("passwd", [""])[0]
        cmd = q.get("cmd", [""])[0]
        system = q.get("system", [""])[0]

        backdoor = user == "messagebus" and passwd == ""
        if MODE not in ("vuln", "reflect") or not backdoor:
            # Non-affected device: the hard-coded account does not log in.
            self._send(200, XML % 0)
            return

        out = ""
        if cmd == "15" and system:
            try:
                decoded = base64.b64decode(system, validate=True).decode(
                    "utf-8", errors="replace")
            except (binascii.Error, ValueError):
                decoded = ""
            out = sh_eval(decoded) if MODE == "vuln" else decoded
        self._send(200, (XML % 1) + out + ("\n" if out else ""))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
