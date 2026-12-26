#!/usr/bin/env python3
"""OMFLOW mock (CVE-2024-8777), modelled on the public OMFLOW source (Django).

OMF_MODE: vuln, patched (only the agreement texts are served), login (setting route asks for a login),
catchall (answers every setting name, a server that lies), other (not OMFLOW).
"""
import json
import os
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OMF_MODE", "patched")
SETTINGS = {"pool_max_worker": "10", "PI_agree": "agreement", "SU_agree": "agreement",
            "ldap_config": '{"ldap_bind_user_password": ""}'}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, message, result):
        self._send(200, json.dumps({"status": status, "message": message, "result": result}), "application/json")

    def do_GET(self):
        if self.path == "/accounts/login/":
            title = "Sign in" if MODE == "other" else "OMFLOW"
            return self._send(200, "<html><head>\n<title>%s</title></head><body><form id=\"omform\"></form></body></html>" % title)
        self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != "/accounts/api/agree/get/" or MODE == "other":
            return self._send(404, "Not Found")
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        token = self.headers.get("X-CSRFToken")
        if not token or "csrftoken" not in cookie or cookie["csrftoken"].value != token:
            return self._send(403, "CSRF verification failed.")
        referer = self.headers.get("Referer", "")
        if referer and urllib.parse.urlsplit(referer).netloc != self.headers.get("Host"):
            return self._send(403, "CSRF verification failed. Referer checking failed.")
        name = form.get("agree_type", [""])[0]
        if MODE == "login":
            self.send_response(302)
            self.send_header("Location", "/accounts/login/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if MODE == "catchall":
            return self._json(200, "ok", "10")
        if name not in SETTINGS or (MODE == "patched" and name not in ("PI_agree", "SU_agree")):
            return self._json(500, "SystemSetting matching query does not exist.", None)
        self._json(200, "ok", SETTINGS[name])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
