#!/usr/bin/env python3
"""DataWizard FTPXQ mock (CVE-2006-5569) — default `test` / `test` and `anonymous` accounts.

Greets with `220 DataWizard Technologies FtpXQ FTP Server <ver> ready`. Only
login, SYST, NOOP and QUIT are served; no file is ever transferred.

FTPXQ_MODE:
  vuln      shipped accounts test/test and anonymous (any password) log in
  patched   both accounts removed: every login is refused (530)
  acceptall every USER/PASS logs in (an accept-any server the feed's random
            login control must catch)
"""
import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FTPXQ_MODE", "patched")
FTP_PORT = int(os.environ.get("FTPXQ_FTP_PORT", "21"))


class FtpHandler(socketserver.StreamRequestHandler):
    def _say(self, line):
        self.wfile.write((line + "\r\n").encode())

    def _ok(self, user, pw):
        if MODE == "acceptall":
            return True
        if MODE == "vuln":
            return (user == "test" and pw == "test") or user.lower() == "anonymous"
        return False

    def handle(self):
        self._say("220 DataWizard Technologies FtpXQ FTP Server 3.01 ready")
        user, logged = None, False
        for raw in self.rfile:
            line = raw.decode("latin-1").strip()
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user, logged = arg, False
                self._say("331 Password required for %s." % arg)
            elif cmd == "PASS":
                if user is not None and self._ok(user, arg):
                    logged = True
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


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        body = b"<html><body>Not Found</body></html>"
        self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    if FTP_PORT:
        ftp = FtpServer(("0.0.0.0", FTP_PORT), FtpHandler)
        threading.Thread(target=ftp.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
