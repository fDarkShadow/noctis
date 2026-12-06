#!/usr/bin/env python3
"""CWP user panel mock for CVE-2025-48703 (file manager changePerm injection).

POST /<user>/index.php?module=filemanager&acc=changePerm is accepted without a
session for an existing non-root account (USERS). The real panel runs
    sh -c 'chmod <t_total> "<currentPath>/<fileName>"'
so only a command substitution ($(...) or backticks) inside t_total executes.
The mock emulates that shell step for the two benign payload shapes the feed
uses, without running a shell: `sleep N` sleeps, and a curl/wget URL — rebuilt
the way sh would, i.e. with empty `$()` removed — is fetched. A bare command
outside a substitution (`curl http://...`) is NOT executed.

Like the real panel (Fenrisk), the shell is only reached when fileName exists
in currentPath = /home/<user>/; otherwise the request errors out first.

Patched mode (0.9.8.1205+) only accepts a numeric mode, so nothing executes.
"""
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CWP_MODE", "patched") == "vuln"
USERS = {"noctisuser"}
# Files every account has (from /etc/skel); the panel only calls the shell
# when fileName exists in currentPath.
HOME_FILES = {".bashrc", ".bash_profile", ".bash_logout"}

LOGIN_PAGE = (
    "<!DOCTYPE html><html><head><title>CWP | User</title></head><body>"
    "<div class=\"login-box\"><h3>Control WebPanel</h3>"
    "<form method=\"post\" action=\"/login/index.php?acc=validate\">"
    "<input name=\"username\"><input name=\"password\" type=\"password\">"
    "</form></div></body></html>"
)

CHANGE_PERM = re.compile(r"^/([A-Za-z0-9_.-]+)/index\.php\?module=filemanager&acc=changePerm$")


def _form(body, ctype):
    """Return the form fields of a multipart or urlencoded body."""
    fields = {}
    m = re.search(r"boundary=(\S+)", ctype or "")
    if m:
        for part in body.split("--" + m.group(1)):
            pm = re.match(r'\r\nContent-Disposition: form-data; name="([^"]+)"\r\n\r\n(.*)\r\n$', part, re.S)
            if pm:
                fields[pm.group(1)] = pm.group(2)
    else:
        for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True):
            fields[k] = v
    return fields


def _substitutions(value):
    """Command substitutions sh would run: $(...) (nesting-aware) and `...`."""
    out, i = [], 0
    while i < len(value):
        if value.startswith("$(", i):
            depth, j = 1, i + 2
            while j < len(value) and depth:
                if value.startswith("$(", j):
                    depth += 1
                    j += 2
                    continue
                if value[j] == ")":
                    depth -= 1
                j += 1
            inner = value[i + 2:j - 1]
            if inner:
                out.append(inner)
            i = j
        elif value[i] == "`":
            j = value.find("`", i + 1)
            if j < 0:
                break
            out.append(value[i + 1:j])
            i = j + 1
        else:
            i += 1
    return out


def _emulate(cmd):
    cmd = cmd.replace("$()", "")
    m = re.search(r"\bsleep\s+(\d+)", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
    m = re.search(r"\b(?:curl|wget)\b[^|]*?(https?://[^\s|;&)]+)", cmd)
    if m:
        try:
            urllib.request.urlopen(m.group(1), timeout=5)
        except Exception:
            pass


class Handler(BaseHTTPRequestHandler):
    server_version = "cwpsrv"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/login/index.php":
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        m = CHANGE_PERM.match(self.path)
        if not m:
            self._send(404, "Not found")
            return
        user = m.group(1)
        if user not in USERS:
            self.send_response(302)
            self.send_header("Location", "/login/index.php")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        form = _form(body, self.headers.get("Content-Type"))
        mode = form.get("t_total", "")
        if form.get("currentPath", "").rstrip("/") != "/home/" + user or form.get("fileName") not in HOME_FILES:
            self._send(200, '{"result":"error","msg":"File not found"}', "application/json")
            return
        if VULN_MODE:
            for cmd in _substitutions(mode):
                _emulate(cmd)
        elif not re.fullmatch(r"[0-7]{3,4}", mode):
            self._send(200, '{"result":"error","msg":"Invalid permissions"}', "application/json")
            return
        if re.fullmatch(r"[0-7]{3,4}", mode):
            self._send(200, '{"result":"success"}', "application/json")
        else:
            # sh: chmod: invalid mode — the file keeps its permissions.
            self._send(200, '{"result":"error","msg":"chmod failed"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
