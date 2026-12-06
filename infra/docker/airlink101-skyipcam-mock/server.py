#!/usr/bin/env python3
# Mock for AirLink101 SkyIPCam1620W — CVE-2015-2280
# OS command injection in GET /maker/snwrite.cgi?mac=<value>, reachable with
# the hard-coded maker account productmaker:ftvsbannedcode.
#
# Every page is behind `WWW-Authenticate: Basic realm="SkyIPCam"`.
# snwrite.cgi without `mac` shows the MAC-write form; with `mac` it formats
# `/etc/init.d/macwrite.sh <mac> 1>/dev/null ` (cut to 127 bytes, like the
# firmware's snprintf(0x80)) and hands it to a tiny shell simulator:
#   - unbalanced parentheses (value cut by the buffer) → syntax error, nothing runs
#   - `${IFS}` expands to a space; $() is substituted innermost first; only `sleep N` (capped at 15 s) and
#     `wget ... http://<url>` (fetches the URL, body discarded) are honoured
#   - `${VAR?}` of an unset VAR aborts the shell before macwrite.sh "runs"
#   - otherwise macwrite.sh would rewrite the MAC: the mock records nothing
#
# Modes (SKYIPCAM_MODE env):
#   vuln          — maker account accepted, mac reaches the shell simulator,
#                   the page is sent after system() returns.
#   rawquery      — like vuln but the CGI does not URL-decode its query: the
#                   raw text after `mac=` reaches the shell.
#   headers_first — like vuln but the status line and headers are flushed
#                   before system() runs: the delay is only in the body, so
#                   the timing branch must time the full response (#1924).
#   patched       — maker account rejected (401) → nothing reachable.
#   slow          — maker account accepted, nothing executed, but every
#                   snwrite.cgi request carrying `mac` takes 6 s (tarpit).
#   reflect       — maker account accepted, nothing executed, but any
#                   http:// URL seen in `mac` is fetched verbatim (URL-scanning
#                   proxy): the $() stays in the path, the OOB token is not rebuilt.
#
# No subprocess / os.system / exec / eval / file I/O.
import base64
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SKYIPCAM_MODE", "patched")

MAKER = "Basic " + base64.b64encode(b"productmaker:ftvsbannedcode").decode()
ADMIN = "Basic " + base64.b64encode(b"admin:admin").decode()

FORM = (
    "<html><head><title>Network Camera</title></head><body>\n"
    "<form action=\"snwrite.cgi\" method=\"get\">\n"
    "MAC Address: <input type=\"text\" name=\"mac\" id=\"mac\" value=\"00:4F:62:1A:2B:3C\">\n"
    "<input type=\"submit\" value=\"Write\">\n"
    "</form></body></html>\n"
)
INDEX = "<html><head><title>Network Camera</title></head><body>SkyIPCam1620W</body></html>\n"
UNAUTH = "<html><body><h1>401 Unauthorized</h1></body></html>\n"


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _run_cmd(cmd):
    cmd = cmd.replace("${IFS}", " ").strip()
    m = re.fullmatch(r"sleep\s+(\d+)", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return ""
    if cmd.startswith("wget "):
        u = re.search(r"http://[^\s']+", cmd)
        if u:
            _fetch(u.group(0))
    return ""


def sh_subst(s):
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    return s


def system(mac):
    line = ("/etc/init.d/macwrite.sh %s 1>/dev/null " % mac).encode()[:127].decode("utf-8", "ignore")
    if line.count("(") != line.count(")"):
        return  # sh: syntax error — nothing runs
    for segment in line.split(";"):
        # Expansion of the argument list runs every $() of the segment; an
        # unset ${VAR?} then aborts the shell before any command executes.
        sh_subst(segment)
        if re.search(r"\$\{[A-Za-z_][A-Za-z0-9_]*\?\}", segment):
            return
        # macwrite.sh / injected plain commands: not simulated.


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauth(self):
        self._send(401, UNAUTH, extra={"WWW-Authenticate": 'Basic realm="SkyIPCam"'})

    def do_GET(self):
        url = urlsplit(self.path)
        auth = self.headers.get("Authorization", "")
        maker = auth == MAKER and MODE != "patched"

        if url.path == "/maker/snwrite.cgi":
            if not maker:
                self._unauth()
                return
            params = parse_qs(url.query, keep_blank_values=True)
            if "mac" not in params:
                self._send(200, FORM)
                return
            mac = params["mac"][0]
            if MODE == "rawquery":
                mac = url.query.split("mac=", 1)[1].split("&", 1)[0]
            if MODE == "headers_first":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.flush()
                system(mac)
                self.wfile.write(FORM.encode())
                return
            if MODE in ("vuln", "rawquery"):
                system(mac)
            elif MODE == "slow":
                time.sleep(6)
            elif MODE == "reflect":
                u = re.search(r"http://[^\s']+", mac)
                if u:
                    _fetch(u.group(0))
            self._send(200, FORM)
            return

        if url.path == "/" and auth in (ADMIN, MAKER) and MODE != "patched":
            self._send(200, INDEX)
            return
        self._unauth()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
