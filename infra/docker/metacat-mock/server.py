#!/usr/bin/env python3
"""Metacat getversion, session, harvesterRegistration and the action=read archive entry.

METACAT_MODE:    vuln (2.19.1, injection evaluated) | patched (3.0.0: servlets gone)
METACAT_VARIANT: "" | escaped (2.x release with quoted parameters) | other (not Metacat)
                 | catchall (2.x release answering passwd to every read)
METACAT_PREFIX:  servlet context, /metacat by default
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("METACAT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("METACAT_VARIANT", "")
PREFIX = os.environ.get("METACAT_PREFIX", "/metacat")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
FILES = {"../etc/passwd": PASSWD, "../etc/hosts": "127.0.0.1\tlocalhost\n"}
INJECT = re.compile(r"^'\|\|CAST\(pg_sleep\((\d+)\)::text AS integer\)\|\|'$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml", cookie=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        version = "2.19.1" if VULN else "3.0.0"
        if VARIANT == "other":
            return self._send(200, "<html><version>2.1.0</version></html>", "text/html")
        if VULN and self.path == PREFIX + "/metacat?action=getversion":
            return self._send(200, '<?xml version="1.0"?><version>%s</version>\n' % version)
        if VULN and self.path == PREFIX + "/metacat?action=getloggedinuserinfo":
            return self._send(200, '<?xml version="1.0"?>\n<user></user>',
                              cookie="JSESSIONID=0123456789ABCDEF; Path=%s; HttpOnly" % PREFIX)
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VULN and url.path == PREFIX + "/metacat" and query.get("action") == ["read"]:
            entry = query.get("archiveEntryName", [""])[0]
            if VARIANT == "catchall":
                return self._send(200, PASSWD, "application/octet-stream")
            if query.get("docid", [""])[0].endswith("../etc") and entry in FILES:
                return self._send(200, FILES[entry], "application/octet-stream")
        self._send(404, "Not found", "text/html")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if not VULN or self.path != PREFIX + "/harvesterRegistration":
            return self._send(404, "Not found", "text/html")
        if "JSESSIONID=" not in (self.headers.get("Cookie") or ""):
            return self._send(200, "", "text/plain")
        match = INJECT.match(form.get("contactEmail", [""])[0])
        if match and VARIANT != "escaped":
            time.sleep(int(match.group(1)))
        self._send(200, "", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
