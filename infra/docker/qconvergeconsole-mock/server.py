#!/usr/bin/env python3
"""Marvell QConvergeConsole 5.5.0.78 (CVE-2025-6794, CVE-2025-6802): page, GWT-RPC methods and download servlet.

PRODUCT=other serves an unrelated site. LOGIN=on protects the console like the Security Login option does.
Files live in memory; getFileFromURL fetches the address it is given, as the product does.
"""
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
OTHER = os.environ.get("PRODUCT") == "other"
LOGIN = os.environ.get("LOGIN") == "on" or not VULN
ROOT = "/QConvergeConsole/"
MODULE = ROOT + "com.qlogic.qms.hba.gwt.Main/"
# BASEDIR=absolute: Tomcat started outside its own directory, so the console uses an absolute web directory.
WEBDIR = "webapps/QConvergeConsole"
if os.environ.get("BASEDIR") == "absolute":
    WEBDIR = "/opt/tomcat/" + WEBDIR
FILES = {}
PAGE = ("<html><head><meta name='gwt:module' content='com.qlogic.qms.hba.gwt.Main=com.qlogic.qms.hba.gwt.Main'>"
        "<title>QConvergeConsole</title></head><body></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if OTHER:
            return self._send(200, "<html><head><title>Another product</title></head></html>")
        if url.path == ROOT:
            return self._send(200, PAGE)
        if url.path == MODULE + "QLogicDownloadServlet" and not LOGIN:
            query = dict(urllib.parse.parse_qsl(url.query))
            folder, name = query.get("folder"), query.get("file")
            data = FILES.pop(f"{folder}/{name}" if folder else name, None)
            return self._send(200, data or b"", "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if OTHER or self.path != MODULE + "gwttestservice":
            return self._send(404, "Not found")
        if LOGIN:
            return self._send(200, "<html><form action='j_security_check'></form></html>")
        if "|saveAsText|" in body:
            call = re.search(r"\|\[B/3308590456\|([^|]*)\|([^|]*)\|1\|2\|3\|4\|3\|5\|5\|6\|7\|8\|6\|(.*)$", body)
            folder, name, data = call.groups()
            if ".." not in name:
                FILES[f"{folder}/{name}"] = bytes(int(b) for b in data.split("|")[1:] if b)
            return self._send(200, f'//OK[1,["{name}"],0,7]', "application/json")
        if "|getFileFromURL|" in body:
            address = re.search(r"\|Z\|([^|]*)\|", body)[1]
            result = ""
            if address.startswith(("http://", "https://")):
                name = address.rsplit("/", 1)[-1]
                try:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    FILES[f"{WEBDIR}/{name}"] = opener.open(address, timeout=10).read()
                    result = f"{WEBDIR}/{name}"
                except OSError:
                    pass
            return self._send(200, f'//OK[1,["{result}"],0,7]', "application/json")
        return self._send(500, "Unknown method")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
