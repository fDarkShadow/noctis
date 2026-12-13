#!/usr/bin/env python3
"""HP Systems Insight Manager mock — CVE-2010-3286 (switchFWInstallStatus.jsp logfile file download).

HPSIM_MODE:
  vuln      the page returns /etc/passwd for logfile=/etc/passwd.
  windows   the page returns win.ini for a ..\\ climb to windows\\win.ini.
  patched   logfile is confined to the log directory (error page, no content).
  blanket   passwd content for every request (the absent-file control must expose it; clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("HPSIM_MODE", "patched")
PAGE = "/mxportal/taskandjob/switchFWInstallStatus.jsp"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            return self._send(200, PASSWD)
        if path != PAGE:
            return self._send(404, "Not found")
        logfile = ""
        for part in query.split("&"):
            if part.startswith("logfile="):
                logfile = unquote(part[8:])
        if MODE == "vuln" and logfile == "/etc/passwd":
            return self._send(200, PASSWD)
        if MODE == "windows" and logfile.replace("\\", "/").lstrip("./").lower() == "windows/win.ini":
            return self._send(200, WININI)
        return self._send(200, "Log file not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
