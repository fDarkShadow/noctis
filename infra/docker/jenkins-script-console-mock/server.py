#!/usr/bin/env python3
"""Jenkins Script Console mock: GET /script (console page), POST /scriptText (Groovy), /crumbIssuer.

The mock does not run Groovy: it evaluates the one statement shape the feed sends,
  println("WORD"+(A*B))
JENKINS_MODE:
  vuln      anonymous may use the console
  crumb     like vuln, but /scriptText needs the Jenkins-Crumb header and the session cookie
  pageonly  the page is served but /scriptText answers 403 (script execution blocked)
  locked    /script answers 403 (login required)
  echo      generic server: 200 on every path, POST bodies echoed, no console page
JENKINS_PREFIX: "" (default) or "/jenkins"
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus
from mocklib import serve

MODE = os.environ.get("JENKINS_MODE", "locked")
PREFIX = os.environ.get("JENKINS_PREFIX", "").rstrip("/")
CRUMB = "9c1e5d0a7b3f48a2c6d9e0f1a2b3c4d5"
SID = "JSESSIONID.noctis=node0abc123"
STMT = re.compile(r'^println\("([A-Za-z]+)"\+\((\d+)\*(\d+)\)\)$')
PAGE = ("<html><head><title>Jenkins Script Console</title></head><body><h1>Script Console</h1>"
        "<p>Type in an arbitrary <a href='https://groovy-lang.org/'>Groovy script</a> and execute it "
        "on the server.</p><form method='post' action='scriptText'><textarea name='script'></textarea>"
        "</form></body></html>")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        path = self.path.split("?")[0]
        return path[len(PREFIX):] if PREFIX and path.startswith(PREFIX) else (None if PREFIX else path)

    def do_GET(self):
        r = self._route()
        if MODE == "echo":
            return self._send(200, "<html><body>echo " + self.path + "</body></html>")
        if r == "/script":
            return self._send(403 if MODE == "locked" else 200, "Forbidden" if MODE == "locked" else PAGE)
        if r == "/crumbIssuer/api/json":
            if MODE == "crumb":
                return self._send(200, '{"_class":"hudson.security.csrf.DefaultCrumbIssuer","crumb":"%s",'
                                       '"crumbRequestField":"Jenkins-Crumb"}' % CRUMB, "application/json",
                                  [("Set-Cookie", SID + "; Path=/; HttpOnly")])
            return self._send(404, "Not found")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        r = self._route()
        if MODE == "echo":
            return self._send(200, body, "text/plain")
        if r != "/scriptText" or MODE in ("locked", "pageonly"):
            return self._send(403, "Forbidden")
        if MODE == "crumb" and (self.headers.get("Jenkins-Crumb") != CRUMB or SID not in (self.headers.get("Cookie") or "")):
            return self._send(403, "No valid crumb was included in the request")
        script = parse_qs(body).get("script", [""])[0]
        m = STMT.match(script)
        if not m:
            return self._send(200, "", "text/plain")
        self._send(200, "%s%d\n" % (m.group(1), int(m.group(2)) * int(m.group(3))), "text/plain;charset=UTF-8")

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
