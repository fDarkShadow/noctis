#!/usr/bin/env python3
import os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("HFS_MODE", "patched")
VULN_MODE = MODE == "vuln"
# HFS_MODE=echo: a non-HFS server that answers 200 and quotes the raw request
# in the body (debug page / WAF block page / honeypot) — a true negative.
ECHO_MODE = MODE == "echo"
# HFS_MODE=macro: template injection works but exec yields no output (e.g. a
# hardened host where cmd.exe cannot be spawned) — exercises the add-macro
# fallback of CVE-2024-23692.
MACRO_ONLY_MODE = MODE == "macro"


def expand_math(s):
    """Expand the innermost {.add|A|B.} / {.mul|A|B.} macros like HFS does
    (inner macros first), rendering integral floats without decimals."""
    def calc(m):
        a, b = float(m.group(2)), float(m.group(3))
        v = a + b if m.group(1) == "add" else a * b
        return str(int(v)) if v == int(v) else str(v)
    return re.sub(r"\{\.(add|mul)\|\s*(-?[0-9.]+)\s*\|\s*(-?[0-9.]+)\s*\.\}", calc, s)

def run_macros(tail, params, exec_ok):
    """Evaluate the few HFS macros the CVE-2024-23692 feed injects:
    {.?NAME.} (URL parameter), {.add|A|B.}, {.exec|CMD|...|out=VAR.} (only
    "cmd /c set /a A*B" is emulated) and {.^VAR.} (variable)."""
    def q(m):
        return params.get(m.group(1), [""])[0]
    variables = {}
    def ex(m):
        parts = m.group(1).split("|")
        cmd, out = parts[0], None
        for p in parts[1:]:
            if p.startswith("out="):
                out = p[4:]
        r = re.fullmatch(r"cmd /c set /a (\d+)\*(\d+)", cmd.strip())
        if exec_ok and r and out:
            variables[out] = str(int(r.group(1)) * int(r.group(2)))
        return ""
    s = re.sub(r"\{\.\?([A-Za-z0-9_]+)\.\}", q, tail)
    s = expand_math(s)
    s = re.sub(r"\{\.exec\|([^{}]*?)\.\}", ex, s)
    s = re.sub(r"\{\.\^([A-Za-z0-9_]+)\.\}", lambda m: variables.get(m.group(1), ""), s)
    return s


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw_path = self.path
        decoded_path = unquote(raw_path)

        if ECHO_MODE:
            raw = self.requestline + "\r\n" + str(self.headers)
            self._send(200, "<html><body><pre>" + raw + "</pre>\n" + unquote(raw) + "</body></html>")
            return

        # CVE-2014-6287: HFS < 2.3c null-byte search macro injection. After a
        # %00 in the search value, the rest is run as HFS script: inner
        # {.add|A|B.} macros are expanded first, then
        # {.cookie|NAME|value=V.} adds a Set-Cookie header. Without value= the
        # real cookie macro only reads the browser cookie (no header).
        # Matched before the CVE-2024-23692 cmd=/exec branch.
        m = None
        if "search=" in raw_path and "%00" in raw_path:
            tail = expand_math(decoded_path.split("\x00", 1)[-1])
            m = re.search(r"\{\.cookie\|([^|.]+)\|\s*value=([^|{}]*?)(?:\|[^{}]*)?\.\}", tail)
        if VULN_MODE and m is not None:
            name, value = m.group(1), m.group(2)
            body = b"<html><title>HFS /</title></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", f"{name}={value}; path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        # CVE-2024-23692 (HFS 2.x template injection): %xxx% breaks the
        # escaping of the search value, %url% re-inserts the rest of the raw
        # URL and ":%password%}" becomes ":}", so what follows runs as macros.
        # %password% must arrive raw — percent-encoded, %url% inserts it as
        # text and nothing runs.
        marker = "%25url%25:%password%}"
        if (VULN_MODE or MACRO_ONLY_MODE) and marker in raw_path:
            params = parse_qs(urlparse(raw_path).query)
            tail = unquote(raw_path.split(marker, 1)[1])
            self._send(200, "<html><title>HFS /</title><body>"
                       + run_macros(tail, params, exec_ok=VULN_MODE)
                       + "</body></html>")
        else:
            self._send(200, "<html><title>HFS - HTTP File Server</title></html>")

    def do_POST(self):
        if not self.headers.get("Content-Type", "").startswith("multipart/form-data"):
            return self.do_GET()
        # CVE-2026-97359: the refused upload's file name is rendered through the
        # template engine on vulnerable builds; fixed builds escape it.
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if ECHO_MODE:
            self._send(200, "<html><body><pre>" + data + "</pre></body></html>")
            return
        m = re.search(r'filename="([^"]*)"', data)
        name = m.group(1) if m else ""
        if VULN_MODE:
            name = expand_math(name)
        else:
            name = name.replace("%", "&#37;").replace("{", "&#123;")
        body = ('[{ "err":"Not allowed.", "name":"%s" }\n]\n' % name).encode("latin-1")
        self.send_response_only(200)
        self.send_header("Server", "HFS 2.4.0 RC7")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
