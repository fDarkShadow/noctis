#!/usr/bin/env python3
"""Mock for CVE-2016-0491 / CVE-2016-0492 (Oracle Application Testing Suite, OLT).

vuln:        POST /olt/Login.do/../../olt/UploadFileUpload.do is let through by the login
             filter (the raw path starts with the whitelisted Login.do); the multipart file
             is stored under /olt/pages/<fileName1> when `directory` points into the war's
             pages dir. GET /olt/pages/<x>.jsp evaluates the scriptlets a JSP would here:
             `<%= a+b %>` and the self-delete scriptlet.
vuln_static: same upload, but the stored .jsp is served back as text (no JSP engine).
patched:     the filter rejects the bypass path (302 to the login page); nothing is stored.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ORACLE_ATS_MODE", "patched")
FILES = {}

UPLOAD_PATH = "/olt/Login.do/../../olt/UploadFileUpload.do"
EXPR_RE = re.compile(r"<%=\s*(\d+)\s*\+\s*(\d+)\s*%>")
SCRIPTLET_RE = re.compile(r"<%[^=].*?%>", re.S)


def parse_multipart(body, ctype):
    m = re.search(r"boundary=([^;\s]+)", ctype)
    out = {}
    if not m:
        return out
    for part in body.split(b"--" + m.group(1).strip('"').encode()):
        if b"\r\n\r\n" not in part:
            continue
        head, _, val = part.partition(b"\r\n\r\n")
        nm = re.search(rb'name="([^"]*)"', head)
        if nm:
            out[nm.group(1).decode()] = val[:-2] if val.endswith(b"\r\n") else val
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/olt/Login.do":
            return self._send(200, "<html><title>Oracle Load Testing Login</title></html>")
        if MODE != "patched" and path.startswith("/olt/pages/"):
            name = path[len("/olt/pages/"):]
            if name in FILES:
                data = FILES[name]
                if name.endswith(".jsp") and MODE == "vuln":
                    text = data.decode("latin-1")
                    text = EXPR_RE.sub(lambda g: str(int(g.group(1)) + int(g.group(2))), text)
                    text = SCRIPTLET_RE.sub("", text)
                    if "File(application.getRealPath" in data.decode("latin-1"):
                        del FILES[name]  # the JSP deletes itself
                    return self._send(200, text, "text/html")
                return self._send(200, data, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n) if n else b""
        if self.path == UPLOAD_PATH and MODE != "patched":
            f = parse_multipart(body, self.headers.get("Content-Type", ""))
            d = f.get("directory", b"").decode("latin-1").replace("\\", "/")
            if f.get("file1") is not None and d.endswith("/war/pages"):
                FILES[f.get("fileName1", b"x").decode()] = f["file1"]
                return self._send(200, "<html>upload done</html>")
            return self._send(500, "error")
        if self.path.startswith("/olt/"):
            return self._send(302, "", extra=[("Location", "/olt/Login.do")])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
