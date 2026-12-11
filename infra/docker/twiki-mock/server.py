#!/usr/bin/env python3
"""TWiki mock — %MAKETEXT{}% command execution (CVE-2012-6329) and debugenableplugins
Perl code injection on view/Main/WebHome (CVE-2014-7236).

TWIKI_MODE:
  vuln        MAKETEXT is evaluated by Locale::Maketext; the command's stdout reaches the
              CGI response in front of TWiki's own headers (marker in the body)
  vuln_blind  same flaw, but the command output never reaches the response (buffered /
              FastCGI install) — only an out-of-band callback proves it
  patched     TWiki >= 5.1.3 / fixed Perl: the text is rendered, nothing is executed
Script directory: /twiki/bin. Only the edit form and the preview (save, action=preview) exist.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("TWIKI_MODE", "patched")
CRYPT = "0123456789abcdef0123456789abcdef"
SID = "fedcba9876543210fedcba9876543210"
BASE = "/twiki/bin"

EDIT_FORM = (
    "<html><head><title>Sandbox.NoctisProbe (edit) - TWiki</title></head><body>"
    '<form name="main" action="%s/save/Sandbox/NoctisProbe" method="post">'
    '<input type="hidden" name="crypttoken" value="%s" />'
    '<textarea name="text"></textarea></form></body></html>'
)


def run_command(cmd):
    """Emulate the shell: `expr a - b` output and the wget/curl callback."""
    out = ""
    m = re.search(r"NOCTIS`expr (\d+) - (\d+)`", cmd)
    if m:
        out = "NOCTIS%d\n" % (int(m.group(1)) - int(m.group(2)))
    u = re.search(r"(?:wget|curl)[^|)]*?(http://[^\s|)]+)", cmd)
    if u:
        try:
            urllib.request.urlopen(u.group(1), timeout=10)
        except Exception:
            pass
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == BASE + "/edit/Sandbox/NoctisProbe":
            self._send(200, EDIT_FORM % (BASE, CRYPT),
                       extra={"Set-Cookie": "TWIKISID=%s; path=/" % SID})
        elif path == BASE + "/view/Main/WebHome":
            self._debugenableplugins()
        else:
            self._send(404, "Not found")

    def _debugenableplugins(self):
        """CVE-2014-7236: the debugenableplugins value is evaled as Perl (TWiki < 6.0.1)."""
        query = unquote(self.path.partition("?")[2])
        page = "<html><head><title>Main.WebHome - TWiki</title></head><body>Welcome</body></html>"
        m = re.search(r'debugenableplugins=\w+;(?:print\(".*?"\);)?print\(system\("(.*)"\)\);exit', query, re.S)
        if MODE.startswith("vuln") and m:
            cmd = m.group(1)
            expr = re.search(r"NOCTIS\$\(\((\d+)-(\d+)\)\)", cmd)
            out = ("NOCTIS%d\n" % (int(expr.group(1)) - int(expr.group(2)))) if expr else ""
            u = re.search(r"(?:wget|curl)[^|)]*?(http://[^\s|)]+)", cmd)
            if u:
                try:
                    urllib.request.urlopen(u.group(1), timeout=10)
                except Exception:
                    pass
            if MODE == "vuln" and out:
                # the script printed its own Content-Type header, then the command output
                return self._send(200, out + "0", ct="text/html")
        self._send(200, page)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if self.path != BASE + "/save/Sandbox/NoctisProbe":
            return self._send(404, "Not found")
        if form.get("crypttoken", [""])[0] != CRYPT or "TWIKISID=" + SID not in (self.headers.get("Cookie") or ""):
            return self._send(403, "Invalid crypttoken")
        text = form.get("text", [""])[0]
        if form.get("action", [""])[0] != "preview":
            return self._send(302, "", extra={"Location": BASE + "/view/Sandbox/NoctisProbe"})
        shown = "<html><body><h1>Preview</h1><pre>" + text.replace("<", "&lt;") + "</pre></body></html>"
        m = re.search(r'MAKETEXT\{"[^"]*\\\\\'\};\s*system q\((.*?)\);\s*\{ #"', text, re.S)
        if MODE.startswith("vuln") and m:
            out = run_command(m.group(1))
            if MODE == "vuln" and out:
                # stdout of the command precedes TWiki's own header block
                return self._send(200, "%s\r\nStatus: 200 OK\r\nContent-type: text/html\r\n\r\n%s" % (out, shown), ct="text/plain")
        self._send(200, shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
