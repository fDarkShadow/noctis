#!/usr/bin/env python3
"""Microsoft IIS 4.0 mock — showcode.asp sample page file read (CVE-1999-0736).

/msadc/Samples/SELECTOR/showcode.asp?source=<path> displays the file named by
"source"; "../" is not rejected. Only winnt/win.ini, windows/win.ini and
boot.ini exist on this mock.

IIS_MODE:
  vuln     traversal returns the file
  patched  sample page removed (404)
  fixed    page present but "source" confined to /msadc/Samples/ (access denied)
  blanket  honeypot: any source returns a win.ini (must not be reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IIS_MODE", "patched")
PAGE = "/msadc/Samples/SELECTOR/showcode.asp"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {
    "winnt/win.ini": WININI,
    "windows/win.ini": WININI,
    "boot.ini": "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n",
}


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Microsoft-IIS/4.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path.lower() != PAGE.lower() or MODE == "patched":
            return self._send(404, "<h2>HTTP 404 - File not found</h2>")
        src = parse_qs(u.query).get("source", [""])[0]
        if MODE == "blanket":
            return self._send(200, "<pre>%s</pre>" % WININI)
        pre = "/msadc/Samples/"
        if not src.startswith(pre):
            return self._send(200, "<html><body>No source specified.</body></html>")
        rest = src[len(pre):]
        if MODE == "fixed" and ".." in rest:
            return self._send(200, "<html><body>Access denied.</body></html>")
        parts = []
        for seg in rest.split("/"):
            if seg == "..":
                if parts:
                    parts.pop()
            elif seg:
                parts.append(seg)
        body = FILES.get("/".join(parts).lower())
        if body is None:
            return self._send(200, "<html><body>Could not open the file.</body></html>")
        return self._send(200, "<html><body><pre>%s</pre></body></html>" % body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
