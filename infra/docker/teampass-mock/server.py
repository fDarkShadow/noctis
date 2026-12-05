#!/usr/bin/env python3
"""TeamPass mock — CVE-2014-3772 (upload.files.php access-control bypass).

Installed under /teampass/ (the feed's loop must find it there).

  index.php                      starts an anonymous session (PHPSESSID) and stores CPM=1
                                 in it, as every TeamPass index.php does.
  Sessions: 2.1.19 (vuln) uses plain PHP sessions; 2.1.20 (patched) uses the encrypted
  handler of sources/sessions.php, which also sets KEY_PHPSESSID (URL-encoded
  "key:auth") and cannot read the session back without it. TEAMPASS_SESSIONS=encrypted
  forces the encrypted handler in vuln mode too (the 2.1.20 betas had it before the fix).
  sources/upload/upload.files.php
    vuln (2.1.19):    session must carry CPM=1,
                      else "Hacking attempt..."; ?PHPSESSID absent -> "No Session was
                      found."; a file name over 255 bytes -> JSON-RPC error 102 (fopen
                      fails); otherwise {"jsonrpc" : "2.0", "result" : null, "id" : "id"}.
    patched (2.1.20): also requires user_id + key in the session -> an anonymous
                      session always gets "Hacking attempt...".
"""
import base64
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("TEAMPASS_MODE", "patched") == "vuln"
ENCRYPTED = not VULN_MODE or os.environ.get("TEAMPASS_SESSIONS") == "encrypted"
BASE = "/teampass"
SESSIONS = {}  # sid -> {"key": "<key:auth>", "data": {...}}

INDEX = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml"><head>
<title>Teampass</title>
</head><body><div id="logo"><img src="includes/images/canevas/logo.png" alt="" /></div>
<form id="form_identify"><input type="text" id="login" /><input type="password" id="pw" /></form>
</body></html>
"""


def cookies(header):
    jar = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            jar[k] = unquote(v)
    return jar


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookies_out=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for c in cookies_out:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self, jar, create):
        """PHP session_start(): plain (2.1.19) or TeamPass's encrypted handler (2.1.20)."""
        out = []
        key = jar.get("KEY_PHPSESSID", "") if ENCRYPTED else "-"
        if ENCRYPTED and ":" not in key:
            k = base64.b64encode(secrets.token_bytes(32)).decode()
            a = base64.b64encode(secrets.token_bytes(32)).decode()
            key = k + ":" + a
            out.append("KEY_PHPSESSID=" + quote(key, safe=""))
        sid = jar.get("PHPSESSID", "")
        sess = SESSIONS.get(sid)
        if sess is None or sess["key"] != key:
            data = {}  # unreadable session -> empty
        else:
            data = sess["data"]
        if not sid or not re.fullmatch(r"[A-Za-z0-9,-]{1,128}", sid):
            sid = secrets.token_hex(13)
            out.insert(0, "PHPSESSID=" + sid + "; path=/")
        if create:
            SESSIONS[sid] = {"key": key, "data": data}
        return data, out

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        jar = cookies(self.headers.get("Cookie"))
        if url.path in (BASE + "/", BASE + "/index.php"):
            data, out = self._session(jar, create=True)
            data["CPM"] = 1
            self._send(200, INDEX, cookies_out=out)
        elif url.path == BASE + "/sources/upload/upload.files.php":
            data, out = self._session(jar, create=False)
            if data.get("CPM") != 1 or (
                not VULN_MODE and not (data.get("user_id") and data.get("key"))
            ):
                self._send(200, "Hacking attempt...", cookies_out=out)
                return
            if "PHPSESSID" not in q:
                self._send(200, "No Session was found.", cookies_out=out)
                return
            name = q.get("name", [""])[0]
            name = re.sub(r"[^\w._]+", "_", name).lower()
            if len(name) + len(".part") > 255:
                self._send(200, '{"jsonrpc" : "2.0", "error" : {"code": 102, "message": "Failed to open output stream."}, "id" : "id"}', cookies_out=out)
                return
            self._send(200, '{"jsonrpc" : "2.0", "result" : null, "id" : "id"}', cookies_out=out)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
