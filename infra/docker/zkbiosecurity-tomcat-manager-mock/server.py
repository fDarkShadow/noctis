#!/usr/bin/env python3
"""ZKTeco ZKBioSecurity Tomcat manager default credentials mock (no CVE).

ZKBIO_MODE:
  vuln      /manager/ accepts zkteco:zkt123 (302 to /manager/html;jsessionid=...?CSRF_NONCE=...), the JMX proxy lists MBeans
            when it gets the Basic header and the JSESSIONID cookie; other credentials get 401.
  patched   the default password is refused (401).
  anyauth   every credential is accepted (the control must keep it silent).
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ZKBIO_MODE", "patched")
SID = "ABCDEF0123456789ABCDEF0123456789"
NONCE = "0123456789ABCDEF0123456789ABCDEF"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            cred = base64.b64decode(auth[6:]).decode()
        except Exception:
            return False
        return MODE == "anyauth" or (MODE == "vuln" and cred == "zkteco:zkt123")

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path not in ("/manager/", "/manager/jmxproxy/"):
            self._send(404, "Not Found")
            return
        if not self._authed():
            self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'})
            return
        if parts.path == "/manager/":
            host = self.headers.get("Host", "localhost")
            self._send(302, "", {"Location": "http://%s/manager/html;jsessionid=%s?org.apache.catalina.filters.CSRF_NONCE=%s" % (host, SID, NONCE)})
        else:
            if "JSESSIONID=" + SID not in self.headers.get("Cookie", ""):
                self._send(401, "Unauthorized")
                return
            self._send(200, "OK - Number of results: 2\n\nName: Catalina:j2eeType=Servlet,name=default\nmodelerType: org.apache.tomcat.util.modeler.BaseModelMBean\nminTime: 0\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
