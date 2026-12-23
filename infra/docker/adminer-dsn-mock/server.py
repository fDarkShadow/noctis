#!/usr/bin/env python3
"""Adminer CVE-2026-56705 mock: login page, login POST and the connection error that follows.

ADM_MODE=vuln hands the server name to the driver (SQLSTATE error), patched refuses it ("Invalid server.").
ADM_NO_MSSQL=1 is an Adminer without the MS SQL driver. ADM_DRIVER=dblib answers with FreeTDS instead of the
Microsoft driver. Like a server with both Microsoft extensions, sqlsrv answers (no SQLSTATE) unless ext=pdo.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from mocklib import serve

VULN = os.environ.get("ADM_MODE", "patched") == "vuln"
DBLIB = os.environ.get("ADM_DRIVER", "") == "dblib"
MSSQL = os.environ.get("ADM_NO_MSSQL", "") != "1"
VERSION = "5.4.2" if VULN else "5.4.3"
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _sid(self):
        return (self.headers.get("Cookie") or "").partition("adminer_sid=")[2].split(";")[0]

    def _new_session(self, server=None):
        sid = f"mock{len(SESSIONS):08d}"
        SESSIONS[sid] = server
        return ("Set-Cookie", f"adminer_sid={sid}; path=/; HttpOnly")

    def _page(self, code=200, error=""):
        mssql = '<option value="mssql">MS SQL' if MSSQL else ""
        err = f"<div class='error'>{error}</div>\n" if error else ""
        headers = [] if self._sid() in SESSIONS else [self._new_session()]
        # Adminer sends its key cookie after the session cookie
        headers.append(("Set-Cookie", "adminer_key=0123456789abcdef0123456789abcdef; path=/; HttpOnly"))
        self._send(code, "<!DOCTYPE html>\n<title>Login - Adminer</title>\n"
                   f"<link rel='stylesheet' href='?file=default.css&amp;version={VERSION}'>\n<h2>Login</h2>\n{err}"
                   "<form action='' method='post'><select name='auth[driver]'><option value=\"server\" selected>MySQL"
                   f"{mssql}</select><input name=\"auth[server]\" placeholder=\"localhost\"></form>\n", headers)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/":
            self._send(404, "Not found")
            return
        query = parse_qs(url.query)
        server = query.get("mssql", [""])[0]
        if not server or SESSIONS.get(self._sid()) != server:
            self._page()
        elif not VULN:
            self._page(403, "Invalid server.")
        elif DBLIB:
            self._page(403, "SQLSTATE[HY000] Unable to connect: Adaptive Server is unavailable or does not exist"
                       f" ({server.split(';')[0]}) (severity 9)")
        elif query.get("ext") == ["pdo"]:
            self._page(403, "SQLSTATE[IMSSP]: An invalid keyword &#039;noctis&#039; was specified in the DSN string.")
        else:
            self._page(403, "[Microsoft][ODBC Driver 18 for SQL Server]TCP Provider: Error code 0x2749.")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        if urlsplit(self.path).path != "/" or form.get("auth[driver]") != ["mssql"] or not MSSQL:
            self._page()
            return
        server = form.get("auth[server]", [""])[0]
        # like PHP, only a session the server created keeps the login
        cookie = self._new_session(server if self._sid() in SESSIONS else None)
        self._send(302, "", [cookie, ("Location", f"?mssql={quote(server, safe='')}&username=noctis")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
