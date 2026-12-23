#!/usr/bin/env python3
# Inert mock of the Copeland / Dixell XWEB EVO login stack (CVE-2026-124002/124004/124007).
# Nothing is executed: an injected `sleep N` is only parsed and waited for.
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XWEB_MODE", "patched")
RELEASE = os.environ.get("XWEB_RELEASE") or ("5.2.3" if MODE == "vuln" else "5.8.8")
# Account name -> storage mode. A wildcard name resolves to the last file found.
ACCOUNTS = {"Administrator": "daily", "operator": "plain", "service": "hashed"}
PAGE = ("<!DOCTYPE html><html><head><title>XWEB</title></head><body><h1>XWEB EVO</h1>"
        "<div>Dixell / Copeland refrigeration supervision - XWEB EVO Client</div></body></html>")
METACHARS = re.compile(r'[";|&`$<>\\]')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, code):
        self._send(200, json.dumps({"status": "error", "code": code}))

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><title>Welcome</title><body>It works</body></html>", "text/html")
        if url.path == "/":
            return self._send(200, PAGE, "text/html")
        if url.path == "/cgi-bin/sysinfo.lua":
            return self._send(200, json.dumps({"status": "ok", "info": {
                "id": "525400123456", "release": RELEASE + ".STANDARD", "timestamp": int(time.time())}}))
        if url.path == "/cgi-bin/xwconsole.cgi" and MODE == "vuln":
            sh = parse_qs(url.query).get("sh", [""])[0]
            m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", sh)
            return self._send(200, "NOCTIS%d\n" % (int(m[1]) * int(m[2])) if m else "", "text/plain")
        if url.path != "/cgi-bin/login.lua":
            return self._send(404, "Not found", "text/plain")
        args = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        user, password = args.get("username", ""), args.get("password", "")
        if MODE == "slow":
            time.sleep(7)
            return self._error("INVALID_PASSWORD")
        if MODE == "acceptall":
            return self._session("Administrator")
        if MODE != "vuln":
            if METACHARS.search(user) or METACHARS.search(password):
                return self._error("INVALID_CHARACTER")
            if user not in ACCOUNTS:
                return self._error("INVALID_USERNAME")
            return self._error("INVALID_PASSWORD")
        injected = re.fullmatch(r'";sleep (\d+);echo "', user)
        if injected:
            time.sleep(min(int(injected.group(1)), 10))
            return self._error("INVALID_PASSWORD")
        if user == "*":
            user = "service"
        mode = ACCOUNTS.get(user)
        if mode is None:
            return self._error("INVALID_USERNAME")
        if mode == "hashed":
            injected = re.search(r"\$\(sleep (\d+)\)", password)
            if injected:
                time.sleep(min(int(injected.group(1)), 10))
        if mode == "daily" and password == "xwebevonewgeneration":
            return self._session(user)
        return self._error("INVALID_PASSWORD")

    def _session(self, user):
        self._send(200, json.dumps({"status": "ok", "user": {
            "id": 0, "username": user, "sses": "0123456789abcdef0123456789abcdef", "desktops": {"main": True}}}))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
