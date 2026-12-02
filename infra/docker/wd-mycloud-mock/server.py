#!/usr/bin/env python3
# Mock for Western Digital My Cloud — CVE-2016-10107 / CVE-2016-10108
# unauthenticated root command injection behind a forged admin cookie
# (`isAdmin=1; username=admin; local_login=1`):
#   - POST /web/google_analytics.php, `arg` parameter
#     (`ganalytics.sh set cloud-device-num <arg>`, output echoed back);
#   - GET / (index.php), `username` cookie read by the login check
#     (`wto -n "<username>" ...`, output not echoed back).
#
# Modes (WDMYCLOUD_MODE env):
#   vuln    — both vectors run through a tiny shell simulator: `|` chains,
#             ` #` comments out the rest, $() and backticks are substituted,
#             and only two inert commands are honoured: `echo` (output) and
#             `wget <http-url>` (fetches the URL, discards the body — the OOB
#             callback; $() in the URL is collapsed first, like a real shell).
#             Nothing else runs.
#   blind   — same as vuln, but google_analytics.php does not echo the
#             command output (only the OOB callback proves it).
#   cookie  — google_analytics.php is fixed (forged cookie rejected), only the
#             index.php `username` cookie vector is still injectable (OOB only).
#   patched — forged cookie rejected, nothing is evaluated.
#   reflect — a "cheating" device that echoes the RAW `arg` value back without
#             shell evaluation ($() stays intact). Proves the feed keys on a
#             genuine collapse, not on reflection.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("WDMYCLOUD_MODE", "patched")
GA_EXEC = MODE in ("vuln", "blind")
COOKIE_EXEC = MODE in ("vuln", "blind", "cookie")

LOGIN_PAGE = (
    "<!DOCTYPE html><html><head><title>WDMyCloud</title></head><body>\n"
    "<div id=\"login\">WD My Cloud — please log in</div>\n"
    "<form action=\"/cgi-bin/login_mgr.cgi\" method=\"post\">"
    "<input name=\"username\"><input type=\"password\" name=\"pwd\"></form>\n"
    "</body></html>\n"
)
GA_OK = '<?xml version="1.0" encoding="UTF-8"?><config><res>1</res></config>\n'


def _run_cmd(cmd):
    """Evaluate one (substitution-resolved) command. Only `echo` produces
    output; `wget <url>` fetches the URL (OOB callback) and outputs nothing."""
    cmd = cmd.strip()
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    if cmd.startswith("wget "):
        m = re.search(r"http://[^\s'\"`]+", cmd)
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


def sh_pipeline(line):
    """Simulate `ganalytics.sh set cloud-device-num <arg>`: drop everything
    after ` #`, split on `|`; the first segment is the legit argument, every
    later one is a command. Returns the last command's output."""
    line = line.split(" #", 1)[0]
    out = ""
    for segment in line.split("|")[1:]:
        out = _run_cmd(sh_subst(segment))
    return out


def parse_cookies(header):
    jar = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            jar[k.strip()] = unquote(v.strip())
    return jar


def forged_admin(jar):
    return jar.get("isAdmin") == "1" and jar.get("local_login") == "1" and "username" in jar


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
        path = urlsplit(self.path).path
        if path in ("/", "/index.php"):
            jar = parse_cookies(self.headers.get("Cookie"))
            if COOKIE_EXEC and "username" in jar:
                # `wto -n "<username>"`: inside double quotes only $() and
                # backticks are substituted; the output is not shown.
                sh_subst(jar["username"])
            self._send(200, LOGIN_PAGE)
            return
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = urlsplit(self.path).path
        if path != "/web/google_analytics.php":
            self._send(404, "Not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        arg = form.get("arg", [""])[0]
        jar = parse_cookies(self.headers.get("Cookie"))

        if GA_EXEC and forged_admin(jar):
            out = sh_pipeline(arg)
            if MODE == "vuln" and out:
                self._send(200, out + "\n" + GA_OK, "text/xml")
            else:
                self._send(200, GA_OK, "text/xml")
        elif MODE == "reflect" and forged_admin(jar):
            self._send(200, "<!-- arg %s -->\n" % arg + GA_OK, "text/xml")
        else:
            self._send(403, "Not authorized", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
