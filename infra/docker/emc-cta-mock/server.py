#!/usr/bin/env python3
"""EMC Cloud Tiering Appliance (CTA) mock — /api/login XXE file read
(CVE-2014-0644, CTA 10.0 through SP1).

On the real appliance, POST /api/login takes an XML document
(<Request><Username/><Password/></Request>). Before the fix the XML parser
resolved external entities, and the Password text was then converted to a
number: a non-numeric value fails with a Java NumberFormatException whose
message, `For input string: "<value>"`, is sent back. An external entity in
<Password> therefore comes back expanded (file read as root).

The mock emulates that flow with canned files — the host's files are never
read. Only `file://` and `http(s)://` SYSTEM ids are handled.

Modes (CTA_MODE):
  vuln     resolves the external entity (canned file:// content, real fetch of
           http:// URLs) and reflects it in the NumberFormatException message.
  patched  rejects any DOCTYPE (Xerces disallow-doctype-decl message, 400).
  blind    resolves the entity (fetches http:// URLs) but answers a generic
           "Login failed" without echoing anything (blind XXE / OOB only).
  blanket  honeypot: returns the fake passwd for ANY request mentioning
           "passwd", even an absent file (control FP trap); no fetching.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("CTA_MODE", "patched")

ROOT_PAGE = """<!DOCTYPE html>
<html><head><title>EMC Cloud Tiering Appliance</title></head>
<body><h1>EMC Cloud Tiering Appliance</h1>
<p>Loading the management console...</p>
<script src="/UxFramework/UxFlashApplication.js"></script></body></html>
"""

FAKE_FILES = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "bin:x:1:1:bin:/bin:/bin/bash\n"
        "daemon:x:2:2:Daemon:/sbin:/bin/bash\n"
        "rffm:x:500:100::/home/rffm:/bin/bash\n"
    ),
}

ENTITY_RE = re.compile(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]*)"\s*>', re.S)
PASSWORD_RE = re.compile(r"<Password>(.*?)</Password>", re.S)


def nfe(value):
    return ("<Response><Status>error</Status><Message>"
            'java.lang.NumberFormatException: For input string: "%s"'
            "</Message></Response>" % value)


def resolve(system_id):
    """Return (content, error) for an external entity SYSTEM id."""
    if system_id.startswith("file://"):
        path = system_id[len("file://"):]
        if path in FAKE_FILES:
            return FAKE_FILES[path], None
        return None, "java.io.FileNotFoundException: %s (No such file or directory)" % path
    if system_id.startswith(("http://", "https://")):
        try:
            with urllib.request.urlopen(system_id, timeout=5) as r:
                return r.read().decode("latin-1"), None
        except Exception as exc:  # noqa: BLE001 - mirrors the parser error
            return None, "java.io.IOException: %s" % exc
    return None, "java.net.MalformedURLException: unknown protocol"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, ROOT_PAGE, "text/html")
        else:
            self._send(404, "Not found")

    def _login(self, data):
        if MODE == "blanket":
            if "passwd" in data:
                return self._send(200, nfe(FAKE_FILES["/etc/passwd"]), "application/xml")
            return self._send(401, "<Response><Status>error</Status><Message>Login failed</Message></Response>", "application/xml")
        if "<!DOCTYPE" in data and MODE == "patched":
            return self._send(400, '<Response><Status>error</Status><Message>DOCTYPE is disallowed when the feature "http://apache.org/xml/features/disallow-doctype-decl" set to true.</Message></Response>', "application/xml")
        entities = {}
        for name, system_id in ENTITY_RE.findall(data):
            content, err = resolve(system_id)
            if err is not None:
                if MODE == "blind":
                    break
                return self._send(500, "<Response><Status>error</Status><Message>%s</Message></Response>" % err, "application/xml")
            entities[name] = content
        m = PASSWORD_RE.search(data)
        password = m.group(1) if m else ""
        for name, content in entities.items():
            password = password.replace("&%s;" % name, content)
        if MODE == "blind":
            return self._send(401, "<Response><Status>error</Status><Message>Login failed</Message></Response>", "application/xml")
        if not password.isdigit():
            return self._send(500, nfe(password), "application/xml")
        return self._send(401, "<Response><Status>error</Status><Message>Login failed</Message></Response>", "application/xml")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("latin-1")
        if self.path.split("?")[0] == "/api/login":
            return self._login(data)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
