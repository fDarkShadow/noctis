#!/usr/bin/env python3
"""Mock Novell ZENworks Asset Management 7.5 — rtrlet servlet hardcoded
maintenance credentials (CVE-2012-4933).

POST /rtrlet/rtr with maintenance=GetConfigInfo_password and the hardcoded
account username=Ivanhoe&password=Scott returns the "Rtrlet Servlet
Configuration Parameters (live)" page, which lists the database account and
its password. Any other password is refused with the maintenance form.

Modes (ZAM_MODE):
  vuln     — 7.5 unpatched: Ivanhoe/Scott unlocks the maintenance calls.
  patched  — hardcoded account removed: Ivanhoe/Scott is refused like any
             other password.
  noauth   — the configuration page is returned whatever the password
             (honeypot / canned page): the random-password control is
             accepted too.
  dropctl  — vulnerable, but any request with a wrong password gets the
             connection closed without a reply (the control is unanswered).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZAM_MODE", "patched")

CONFIG_PAGE = (
    "<html><head><title>Rtrlet Servlet</title></head><body>"
    "<b>Rtrlet Servlet Configuration Parameters (live)</b><br/>"
    "ApplicationName = Novell ZENWorks Asset Management<br/>"
    "Version = 7.5<br/>"
    "DBType = MSSQL<br/>"
    "DBServer = zam-db.example.local<br/>"
    "DBName = ZENWorks<br/>"
    "DBUser = zamadmin<br/>"
    "DBPassword = S3cr3tZamDbPw<br/>"
    "CollectionServer = zam-cs.example.local<br/>"
    "</body></html>"
)

MAINT_FORM = (
    "<html><head><title>Rtrlet Servlet</title></head><body>"
    "<b>Rtrlet Servlet Maintenance</b><br/>"
    "<font color=\"red\">Invalid user name or password.</font><br/>"
    "<form method=\"POST\" action=\"/rtrlet/rtr\">"
    "<input type=\"hidden\" name=\"maintenance\" value=\"\"/>"
    "User name: <input type=\"text\" name=\"username\"/><br/>"
    "Password: <input type=\"password\" name=\"password\"/><br/>"
    "<input type=\"submit\" name=\"send\" value=\"Submit\"/>"
    "</form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Coyote/1.1"
    sys_version = ""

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
        if path == "/rtrlet/rtr":
            self._send(200, MAINT_FORM.replace(
                "<font color=\"red\">Invalid user name or password.</font><br/>", ""))
        else:
            self._send(404, "<html><body><h1>HTTP Status 404 - %s</h1></body></html>" % path)

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        if path != "/rtrlet/rtr":
            self._send(404, "<html><body><h1>HTTP Status 404 - %s</h1></body></html>" % path)
            return
        maint = form.get("maintenance", [""])[0]
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        hardcoded = user == "Ivanhoe" and pw == "Scott"
        if MODE == "noauth":
            ok = True
        elif MODE in ("vuln", "dropctl"):
            ok = hardcoded
        else:
            ok = False
        if MODE == "dropctl" and not hardcoded:
            self.close_connection = True
            self.wfile.flush()
            self.connection.close()
            return
        if ok and maint == "GetConfigInfo_password":
            self._send(200, CONFIG_PAGE)
        else:
            self._send(200, MAINT_FORM)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
