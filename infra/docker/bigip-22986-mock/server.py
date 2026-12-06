#!/usr/bin/env python3
"""F5 BIG-IP iControl REST mock for CVE-2021-22986.

BIGIP_MODE=vuln: /mgmt/shared/authn/login honours a client-supplied
loginReference pointing back at the box (the SSRF of CVE-2021-22986) and
issues an admin X-F5-Auth-Token without any password; /mgmt/tm/util/bash
runs "echo ..." (bash arithmetic $((A*B)) expanded) for a request carrying
an issued token and answers 401 otherwise, like a real BIG-IP.
BIGIP_MODE=patched: the login answers 401 (fixed builds reject the
loginReference without credentials), so no token is ever issued.
BIGIP_MODE=echo: a non-BIG-IP server that answers 200 to everything and
quotes the raw request (debug page / WAF block page / honeypot) — a true
negative.
"""
import json, os, random, re, string
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BIGIP_MODE", "patched")
VULN_MODE = MODE == "vuln"
ECHO_MODE = MODE == "echo"

TOKENS = set()


def run_bash(args):
    """Emulate `bash -c '<echo ...>'`: only echo is supported, with the
    $((A*B)) / $((A+B)) arithmetic expansions bash performs."""
    m = re.fullmatch(r"\s*-c\s+'(.*)'\s*", args, re.S)
    if not m:
        return ""
    cmd = m.group(1).strip()
    if not cmd.startswith("echo "):
        return ""
    out = cmd[5:]
    out = re.sub(r"\$\(\(\s*(\d+)\s*\*\s*(\d+)\s*\)\)",
                 lambda x: str(int(x.group(1)) * int(x.group(2))), out)
    out = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
                 lambda x: str(int(x.group(1)) + int(x.group(2))), out)
    return out + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauth(self):
        self._send(401, json.dumps({
            "code": 401,
            "message": "Authorization failed: no user authentication header or token detected.",
            "referer": "127.0.0.1", "restOperationId": 1, "kind": ":resterrorresponse"}))

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("latin-1") if n else ""

    def do_POST(self):
        body = self._body()
        if ECHO_MODE:
            raw = self.requestline + "\r\n" + str(self.headers) + "\r\n" + body
            self._send(200, "<html><body><pre>" + raw + "</pre></body></html>", "text/html")
            return

        if self.path == "/mgmt/shared/authn/login":
            try:
                req = json.loads(body)
            except ValueError:
                req = {}
            link = str(((req.get("loginReference") or {}).get("link")) or "")
            if VULN_MODE and req.get("username") and "localhost" in link:
                tok = "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(26))
                TOKENS.add(tok)
                self._send(200, json.dumps({
                    "username": req["username"],
                    "loginReference": {"link": link},
                    "token": {
                        "token": tok, "name": tok, "userName": req["username"],
                        "authProviderName": "local", "timeout": 1200,
                        "kind": "shared:authz:tokens:authtokenitemstate",
                        "selfLink": "https://localhost/mgmt/shared/authz/tokens/" + tok,
                    },
                    "generation": 0, "lastUpdateMicros": 0}))
            else:
                self._unauth()
            return

        if self.path == "/mgmt/tm/util/bash":
            if self.headers.get("X-F5-Auth-Token", "") not in TOKENS:
                self._unauth()
                return
            try:
                req = json.loads(body)
            except ValueError:
                req = {}
            self._send(200, json.dumps({
                "kind": "tm:util:bash:runstate",
                "command": "run",
                "utilCmdArgs": req.get("utilCmdArgs", ""),
                "commandResult": run_bash(str(req.get("utilCmdArgs", ""))),
            }))
            return

        self._send(404, json.dumps({"code": 404, "message": "Public URI path not registered", "kind": ":resterrorresponse"}))

    def do_GET(self):
        if ECHO_MODE:
            raw = self.requestline + "\r\n" + str(self.headers)
            self._send(200, "<html><body><pre>" + raw + "</pre></body></html>", "text/html")
            return
        self._send(404, json.dumps({"code": 404, "message": "Public URI path not registered", "kind": ":resterrorresponse"}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
