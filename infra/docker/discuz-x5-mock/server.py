#!/usr/bin/env python3
"""Discuz! X5.0 mock: quick-login token reply and api/db/dbbak.php.

DISCUZ_X5_MODE: vuln (20260501, token signed with UC_KEY) | patched (20260510,
token signed with another key) | other (answers "-1" to any API code).
DISCUZ_X5_DIR: install folder ("" = web root).
"""
import base64
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DISCUZ_X5_MODE", "patched")
DIR = os.environ.get("DISCUZ_X5_DIR", "").rstrip("/")
UC_KEY = b"noctis-uc-key"
LOGIN_KEY = UC_KEY if MODE == "vuln" else b"noctis-default-key"
FORMHASH = "9e204e8b"
SALT = "n91nu7Uz"


def sign(key, text):
    mac = hashlib.sha256(key + text).hexdigest()[:16].encode()
    return base64.b64encode(mac + text).decode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", cookies=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        arg = lambda k: q.get(k, [""])[0]
        if url.path == DIR + "/member.php" and arg("mod") == "logging":
            if not arg("loginsubmit"):
                form = f'<root><![CDATA[<input type="hidden" name="formhash" value="{FORMHASH}" />]]></root>'
                return self._send(200, form, "text/xml", (
                    f"UPYt_2132_saltkey={SALT}; path=/; HttpOnly",
                    "UPYt_2132_sid=lHpa11; path=/",
                ))
            if arg("formhash") != FORMHASH or f"_saltkey={SALT}" not in self.headers.get("Cookie", ""):
                return self._send(200, "<root><![CDATA[submit_invalid]]></root>", "text/xml")
            token = sign(LOGIN_KEY, f"{arg('username')}\t{arg('password')}\t0".encode())
            return self._send(200, "<root><![CDATA[<script>showWindow('login', 'member.php?mod=logging"
                              f"&action=login&auth={quote(token, safe='')}&referer=x')</script>]]></root>", "text/xml")
        if url.path == DIR + "/api/db/dbbak.php":
            if MODE == "other":
                return self._send(200, "-1")
            code = unquote(url.query.partition("code=")[2].partition("&")[0])
            try:
                raw = base64.b64decode(code, validate=True)
            except ValueError:
                raw = b""
            text = raw[16:]
            if not text or base64.b64decode(sign(UC_KEY, text))[:16] != raw[:16]:
                return self._send(200, "Invalid Request")
            params = parse_qs(text.decode("utf-8", "replace"))
            return self._send(200, "-1" if params.get("method") == ["ping"] else "")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
