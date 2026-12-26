#!/usr/bin/env python3
"""Fortra FileCatalyst Workflow mock (CVE-2024-5276): anonymous logon, JOBID injection, account logon.

FCW_MODE  vuln | patched | no_anonymous | any_login (every logon succeeds) | other
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FCW_MODE", "patched")
SESSION = "0123456789ABCDEF0123456789ABCDEF"
TOKEN = "F00DF00DF00D"
USERS = {}
STATE = {"anonymous": False, "drop": False}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _anonymous(self):
        return STATE["anonymous"] and "JSESSIONID=" + SESSION in (self.headers.get("Cookie") or "")

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/workflow/":
            return self._send(200, '<a href="/workflow/jsp/logon.jsp;jsessionid=%s">FileCatalyst Workflow</a>' % SESSION)
        if url.path.startswith("/workflow/jsp/logon.jsp"):
            if STATE["drop"]:
                STATE["drop"] = False
                self.close_connection = True
                return
            link = ""
            if MODE != "no_anonymous":
                link = '<a href="/workflow/logonAnonymous.do?FCWEB.FORM.TOKEN=%s" id="logonAnonymousLink">Anonymous</a>' % TOKEN
            return self._send(200, '<title>FileCatalyst Workflow</title><form action="/workflow/logon.do;jsessionid=%s">'
                                   '<input type="hidden" name="FCWEB.FORM.TOKEN" value="%s"></form>%s' % (SESSION, TOKEN, link))
        if url.path == "/workflow/logonAnonymous.do" and MODE != "no_anonymous":
            STATE["anonymous"] = True
            self.send_response(302)
            self.send_header("Location", "/workflow/jsp/order.jsp")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if url.path == "/workflow/jsp/order.jsp":
            return self._send(200, "<h2>Choose an Order Type</h2>")
        if url.path == "/workflow/servlet/pdf_servlet" and self._anonymous():
            job = parse_qs(url.query).get("JOBID", [""])[0]
            if MODE in ("vuln", "drop_after_insert"):
                added = re.match(r"1';INSERT INTO DOCTERA_USERS \(.*VALUES\('(\w+)', NULL, '([0-9A-F]{32})'", job)
                removed = re.match(r"1';DELETE FROM DOCTERA_USERS WHERE USERNAME='(\w+)';-- -$", job)
                if added:
                    USERS[added.group(1)] = added.group(2)
                    STATE["drop"] = MODE == "drop_after_insert"
                if removed:
                    USERS.pop(removed.group(1), None)
            return self._send(200, "")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if MODE == "other" or urlsplit(self.path).path != "/workflow/logon.do":
            return self._send(404, "Not found")
        user = form.get("username", [""])[0]
        digest = hashlib.md5(form.get("password", [""])[0].encode()).hexdigest().upper()
        if form.get("FCWEB.FORM.TOKEN", [""])[0] != TOKEN:
            return self._send(200, "<title>FileCatalyst Workflow</title><p>Your session timed out.</p>")
        if MODE == "any_login" or USERS.get(user) == digest:
            return self._send(200, "<title>FileCatalyst Workflow Administration</title><p>%s</p>" % user)
        self._send(200, "<title>FileCatalyst Workflow</title><p>Your username/password are not correct</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
