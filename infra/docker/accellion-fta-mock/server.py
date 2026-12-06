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
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("FTA_MODE", "patched")


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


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

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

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
