#!/usr/bin/env python3
"""Cisco UCS Manager mock — Shellshock via /ucsm/isSamInstalled.cgi
(cisco-sa-20140926-bash: CVE-2014-6271 / CVE-2014-6278).

The UCS Manager web UI runs `/ucsm/isSamInstalled.cgi` through bash, which
imports every CGI environment variable (HTTP_USER_AGENT, ...) and parses values
starting with `() {` as function definitions. This mock simulates three bash
builds:

  CISCO_UCS_MODE=vuln       pre-patch bash: the classic `() { ...; }; cmd`
                            trailer (CVE-2014-6271) AND the CVE-2014-6278
                            `() { _; X; } >_[$($())] { cmd; }` form both run.
  CISCO_UCS_MODE=vuln_6278  bash patched for CVE-2014-6271/-7169 only: the
                            classic trailer is ignored, the CVE-2014-6278 form
                            still runs.
  CISCO_UCS_MODE=patched    fully patched bash: no header is ever evaluated.

"Running" a command is simulated: only `echo` is honoured, with shell
arithmetic `$((A*B))` expanded — the benign probe the feed sends. Anything else
is ignored. The CGI's stdout is parsed CGI-style (headers, blank line, body).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CISCO_UCS_MODE", "patched")

CGI_PATH = "/ucsm/isSamInstalled.cgi"

# CVE-2014-6271: `() { <body> }; <trailing commands>`
CLASSIC_RE = re.compile(r"^\(\)\s*\{[^}]*\};(?P<cmds>.*)$", re.S)
# CVE-2014-6278: `() { _; <x>; } >_[$($())] { <commands> }`
CVE_6278_RE = re.compile(r"^\(\)\s*\{\s*_;[^}]*\}\s*>_\[\$\(\$\(\)\)\]\s*\{(?P<cmds>.*)\}\s*$", re.S)
ARITH_RE = re.compile(r"\$\(\(\s*(\d+)\s*\*\s*(\d+)\s*\)\)")

LOGIN_PAGE = (
    "<html><head><title>Cisco UCS Manager</title></head>"
    "<body><h1>Cisco Unified Computing System (UCS) Manager</h1></body></html>"
)


def _run(cmds):
    """Simulate bash running `cmds`: honour `echo` only, expand $((A*B))."""
    out = []
    for cmd in cmds.split(";"):
        cmd = cmd.strip()
        if cmd == "echo":
            out.append("")
        elif cmd.startswith("echo "):
            out.append(ARITH_RE.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), cmd[5:]))
    return "\n".join(out) + "\n"


def _evaluated(value):
    """Return the CGI stdout bash would produce for this env value, or None."""
    if MODE == "patched" or not value.startswith("() {"):
        return None
    m = CVE_6278_RE.match(value)
    if m:  # still runs on bash patched for 6271/7169 only
        return _run(m.group("cmds"))
    m = CLASSIC_RE.match(value)
    if m and MODE == "vuln":
        return _run(m.group("cmds"))
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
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
        path = self.path.split("?")[0]
        if path == CGI_PATH:
            for hdr in ("User-Agent", "Referer", "Cookie"):
                stdout = _evaluated(self.headers.get(hdr, ""))
                if stdout is not None:
                    # CGI output: header lines, blank line, body
                    _, _, body = stdout.partition("\n\n")
                    self._send(200, body)
                    return
            # Not evaluated: the CGI echoes the received User-Agent back (a
            # reflection), so the patched hosts prove a reflected, unevaluated
            # `NOCTIS$((A*B))` never matches the feed's computed token.
            self._send(200, "false\nUA: " + self.headers.get("User-Agent", "") + "\n")
        elif path in ("/", "/ucsm/", "/ucsm/ucsm.jnlp"):
            self._send(200, LOGIN_PAGE, "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
