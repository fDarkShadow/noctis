#!/usr/bin/env python3
# Mock for the Ctek SkyRouter 4200 / 4300 web interface — CVE-2011-5010
# unauthenticated OS command injection through PINGADDRESS of
# /apps/a3/cfg_ethping.cgi (CMD=u).
#
# Env SKYROUTER_MODE:
#   vuln          PINGADDRESS is spliced into `ping -c 3 <addr>` run by a shell;
#                 the command output is returned in the page.
#   blind         same execution, but the page never shows the output (only
#                 the wget OOB callback can prove it).
#   reflect       not injectable; echoes PINGADDRESS verbatim in the page.
#   strip_reflect not injectable; echoes PINGADDRESS with every
#                 non-alphanumeric character removed.
#   patched       (default) PINGADDRESS must be an IPv4 address / hostname;
#                 anything else is rejected and echoed back literally.
#
# The "shell" is a tiny simulator: it resolves `expr a + b` / $(...) in
# backticks, $((a+b)) arithmetic and '' quote pairs, splits on ; & | and
# honours only echo, expr, wget <http-url>
# (fetches the URL = OOB callback, prints nothing) and ping.
# No subprocess / os.system / exec / eval / disk I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SKYROUTER_MODE", "patched")
CGI = "/apps/a3/cfg_ethping.cgi"

PAGE = ("<html><head><title>Ctek SkyRouter - Ethernet Ping</title></head><body>\n"
        "<h2>SkyRouter 4200 Configuration</h2>\n"
        "<form method=\"post\" action=\"%s\">\n"
        "<input type=\"hidden\" name=\"MYLINK\" value=\"%s\">\n"
        "<input type=\"hidden\" name=\"CMD\" value=\"u\">\n"
        "Ping address: <input type=\"text\" name=\"PINGADDRESS\" value=\"\">\n"
        "<input type=\"submit\" value=\"Ping\"></form>\n"
        "<pre>%%s</pre>\n</body></html>\n") % (CGI, CGI)


def _run_cmd(cmd):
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
    if cmd.startswith("ping"):
        args = cmd.split()
        host = args[-1] if len(args) > 1 and args[-1] != "3" else ""
        if not host:
            return "BusyBox v1.00 multi-call binary\n\nUsage: ping [OPTION]... host"
        return "PING %s: 56 data bytes\n--- %s ping statistics ---\n3 packets transmitted, 0 packets received, 100%% packet loss" % (host, host)
    return ""


def sh_subst(s):
    s = s.replace("''", "")
    s = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
               lambda m: str(int(m.group(1)) + int(m.group(2))), s)
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[:m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    while guard < 200:
        m = re.search(r"`([^`]*)`", s)
        if not m:
            break
        s = s[:m.start()] + _run_cmd(m.group(1)) + s[m.end():]
        guard += 1
    return s


def sh_run(line):
    out = []
    for seg in re.split(r"\|\||&&|[;&|\n]", line):
        res = _run_cmd(sh_subst(seg))
        if res:
            out.append(res)
    return "\n".join(out)


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_GET(self, form=None):
        if urlsplit(self.path).path != CGI:
            self._send(404, "<html><body>404 Not Found</body></html>\n")
            return
        form = form or {}
        addr = form.get("PINGADDRESS", "")
        if form.get("CMD") != "u" or not addr:
            self._send(200, PAGE % "")
            return
        if MODE in ("vuln", "blind"):
            out = sh_run("ping -c 3 " + addr)
            self._send(200, PAGE % ("" if MODE == "blind" else out))
        elif MODE == "reflect":
            self._send(200, PAGE % ("ping: unknown host " + addr))
        elif MODE == "strip_reflect":
            self._send(200, PAGE % ("ping: unknown host " + re.sub(r"[^A-Za-z0-9]", "", addr)))
        else:
            if re.fullmatch(r"[A-Za-z0-9.-]{1,253}", addr):
                self._send(200, PAGE % esc(_run_cmd("ping -c 3 " + addr)))
            else:
                self._send(200, PAGE % ("Invalid address: " + esc(addr)))

    def do_POST(self):
        self.do_GET(self._form())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
