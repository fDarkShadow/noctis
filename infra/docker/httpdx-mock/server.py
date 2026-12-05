#!/usr/bin/env python3
"""httpdx mock (CVE-2009-3711, CVE-2009-4769, CVE-2009-4770).

Only the HTTP Server banner matters: httpdx answers every request with
`Server: httpdx/<version> (Win32)`. Vuln mode advertises 1.4 (the version the
Metasploit module targets), patched mode the fixed 1.4.4. HTTPDX_VERSION overrides
the advertised version (e.g. 1.4.3, 0.5b, 1.5.4) to exercise the version compare.
The overflow itself is never reproduced: the feed must not send it.

The FTP component (CVE-2009-4769 / CVE-2009-4770) listens on HTTPDX_FTP_PORT (21)
and greets with `220 httpdx/<version> (Win32)`, the banner Metasploit fingerprints.
Vuln mode keeps the shipped `moderator` / `pass123` account; patched mode has the
moderator password changed (530). HTTPDX_FTP_MODE=acceptall accepts any password
(an accept-any server the feed's random-password control must catch);
HTTPDX_FTP_MODE=lock_after_login closes every connection once a login worked, so
the control login cannot run (restart the mock between scans).
The tolog() format string is never reproduced either.
"""
import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("HTTPDX_MODE", "patched") == "vuln"
VERSION = os.environ.get("HTTPDX_VERSION") or ("1.4" if VULN_MODE else "1.4.4")

FTP_PORT = int(os.environ.get("HTTPDX_FTP_PORT", "21"))
FTP_MODE = os.environ.get("HTTPDX_FTP_MODE", "")
FTP_STATE = {"logged_once": False}
FTP_ACCOUNTS = {"moderator": "pass123"} if VULN_MODE else {"moderator": "S3cure-Changed!"}


class FtpHandler(socketserver.StreamRequestHandler):
    def _say(self, line):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        if FTP_MODE == "lock_after_login" and FTP_STATE["logged_once"]:
            return
        self._say("220 httpdx/%s (Win32)" % VERSION)
        user, logged = None, False
        for raw in self.rfile:
            line = raw.decode("latin-1").strip()
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user, logged = arg, False
                self._say("331 Password required for %s." % arg)
            elif cmd == "PASS":
                ok = user is not None and (
                    FTP_MODE == "acceptall" or FTP_ACCOUNTS.get(user) == arg)
                if ok:
                    logged = True
                    FTP_STATE["logged_once"] = True
                    self._say("230 User %s logged in." % user)
                else:
                    self._say("530 Login incorrect.")
            elif cmd == "SYST":
                self._say("215 Windows_NT" if logged else "530 Please login with USER and PASS.")
            elif cmd == "NOOP":
                self._say("200 NOOP command successful.")
            elif cmd == "QUIT":
                self._say("221 Goodbye.")
                return
            else:
                self._say("500 Command not understood.")


class FtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


PAGE = (
    "<html><head><title>httpdx</title></head><body>"
    "<h1>It works!</h1><p>httpdx web server</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "httpdx/%s (Win32)" % VERSION

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    if FTP_PORT:
        ftp = FtpServer(("0.0.0.0", FTP_PORT), FtpHandler)
        threading.Thread(target=ftp.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
