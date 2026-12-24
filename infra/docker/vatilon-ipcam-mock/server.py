#!/usr/bin/env python3
# Vatilon-like camera web API (session handler only).
#   vuln       login1 hands out a session whatever the credentials are
#   vuln_login login1 checks them, login does not
#   vuln_login also covers: login1 refuses but still sends a dead Session-Id, no logout (one finding only)
#   preauth    login fails yet its session passes "check"; the API stays closed
#   patched    both check them
#   default    every request is accepted, whatever the session (the control must keep the test quiet)
#   other      unrelated web server answering 200 everywhere with a Session-Id header
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VATILON_MODE", "patched")
SESSIONS = set()
PREAUTH = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "other":
            return self._send(200, "<html>Welcome</html>", {"Session-Id": "abc"})
        if url.path == "/cgi-bin/web.cgi" and q.get("mod") == "device" and q.get("cmd") == "get":
            if MODE == "default" or self.headers.get("Session-Id", "") in SESSIONS:
                return self._send(200, json.dumps({"devtype": "H44", "version": "V1.16.41-20250725"}))
            return self._send(200, json.dumps({"status": "expired"}))
        if url.path != "/cgi-bin/web.cgi" or q.get("mod") != "session":
            return self._send(404, "Not found")
        cmd = q.get("cmd")
        if cmd in ("login", "login1"):
            open_cmd = (MODE == "vuln" and cmd == "login1") or (MODE == "vuln_login" and cmd == "login")
            if not (open_cmd or MODE == "default"):
                if MODE == "vuln_login":
                    return self._send(200, json.dumps({"status": "error"}), {"Session-Id": "dead"})
                if MODE == "preauth":
                    sid = secrets.token_hex(16)
                    PREAUTH.add(sid)
                    return self._send(200, json.dumps({"status": "error"}), {"Session-Id": sid})
                return self._send(200, json.dumps({"status": "error"}))
            sid = secrets.token_hex(16)
            SESSIONS.add(sid)
            return self._send(200, json.dumps({"status": "ok"}), {"Session-Id": sid})
        sid = self.headers.get("Session-Id", "")
        if cmd == "check":
            ok = MODE == "default" or sid in SESSIONS or sid in PREAUTH
            return self._send(200, json.dumps({"status": "ok" if ok else "expired"}))
        if cmd == "logout":
            if MODE != "vuln_login":
                SESSIONS.discard(sid)
            return self._send(200, json.dumps({"status": "ok"}))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
