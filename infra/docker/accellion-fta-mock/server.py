#!/usr/bin/env python3
# Mock for Accellion FTA <= 9.11.200 — CVE-2015-2857
# POST /tws/getStatus passes the form field `oauth_token` into a system()
# command line wrapped in single quotes (`... '<oauth_token>' ...`).
# A tiny shell simulator honours only: the leading `'` closing the quote,
# `;`-separated commands, `sleep N` (capped at 15 s), `wget ... http://<url>`
# (fetches the URL), empty quotes `''` (quote removal) and `echo`.
#
# Modes (FTA_MODE env):
#   vuln     — oauth_token reaches the shell simulator.
#   patched  — oauth_token is validated; an injected value is rejected.
#   slow     — nothing executed, but every request carrying a quote takes 6 s.
#   reflect  — nothing executed, but any http:// URL seen in oauth_token is
#              fetched verbatim (URL scanner): quote removal is not applied,
#              so the OOB token is not rebuilt.
#
#
# CVE-2015-2856 (GET /courier/intermediate_login.html and /intermediate_login.html):
# template() in function.inc appends the `statecode` cookie to a template path
# and reads that file, so `../` plus a trailing NUL byte reads any file the web
# user can read. vuln serves the canned /etc/passwd; patched answers the
# "Missing session ID" page of FTA_9_11_210; blanket prints the passwd on every
# login-page request; honeypot serves it for any statecode ending in etc/passwd.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("FTA_MODE", "patched")


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "apache:x:48:48:Apache:/var/www:/sbin/nologin\n"
)
LOGIN_PATHS = ("/courier/intermediate_login.html", "/intermediate_login.html")
LOGIN_PAGE = "<html><head><title>Accellion</title></head><body>Please log in. Accellion, Inc</body></html>"
MISSING_SESSION = "<html><body>Error: Missing session ID<br>Accellion, Inc</body></html>"
# Directories of the simulated appliance file system (template dir is the deepest).
DIRS = {"home", "seos", "courier", "templates", "etc"}


def read_template(statecode):
    """Simulated template(): open(<template dir>/<statecode>) with the NUL cut."""
    path = statecode.split("\0")[0]
    stack = ["home", "seos", "courier", "templates"]
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if stack:
                stack.pop()
            continue
        if stack and stack[-1] == "etc" and part == "passwd":
            stack.append(part)
        elif part in DIRS and (not stack or stack[-1] != "passwd"):
            stack.append(part)
        else:
            return None  # missing component
    return PASSWD if stack == ["etc", "passwd"] else None


def statecode_of(cookie):
    for item in (cookie or "").split(";"):
        k, _, v = item.strip().partition("=")
        if k == "statecode":
            return unquote(v)
    return None


def shell(token):
    # `... '<token>' ...`: the first quote of the token closes the opened one.
    if not token.startswith("'"):
        return
    for cmd in token[1:].split(";"):
        cmd = cmd.replace("''", "").strip().strip("'").strip()
        m = re.fullmatch(r"sleep\s+(\d+)", cmd)
        if m:
            time.sleep(min(int(m.group(1)), 15))
        elif cmd.startswith("wget "):
            u = re.search(r"http://\S+", cmd)
            if u:
                _fetch(u.group(0))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path not in LOGIN_PATHS:
            self._send(404, "Not found", "text/plain")
            return
        hdr = {"Expires": "Mon, 26 Jul 1997 05:00:00 GMT"}
        sc = statecode_of(self.headers.get("Cookie"))
        if MODE == "blanket":
            self._send(200, PASSWD, "text/html", hdr)
        elif MODE == "honeypot" and sc is not None and sc.split("\0")[0].endswith("etc/passwd"):
            self._send(200, PASSWD, "text/html", hdr)
        elif MODE == "patched":
            self._send(200, MISSING_SESSION, "text/html", hdr)
        elif MODE in ("vuln", "slow", "reflect") and sc is not None:
            content = read_template(sc)
            self._send(200, content if content is not None else "", "text/html", hdr)
        else:
            self._send(200, LOGIN_PAGE, "text/html", hdr)

    def do_POST(self):
        if self.path != "/tws/getStatus":
            self._send(404, "Not found", "text/plain")
            return
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("utf-8", "ignore"), keep_blank_values=True)
        tid = form.get("transaction_id", [""])[0]
        token = form.get("oauth_token", [""])[0]
        if MODE == "patched" and not re.fullmatch(r"[A-Za-z0-9._-]*", token):
            self._send(400, '{"result_msg":"Invalid token","transaction_id":"%s"}' % tid)
            return
        if MODE == "vuln":
            shell(token)
        elif MODE == "slow" and "'" in token:
            time.sleep(6)
        elif MODE == "reflect":
            u = re.search(r"http://[^\s;]+", token)
            if u:
                _fetch(u.group(0))
        self._send(200, '{"result_msg":"Success","transaction_id":"%s"}' % tid)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
