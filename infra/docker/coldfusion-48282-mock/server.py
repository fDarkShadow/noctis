#!/usr/bin/env python3
"""Mock Adobe ColdFusion RDS — CVE-2026-48282 FILEIO path traversal.

POST /CFIDE/main/ide.cfm?...ACTION=FILEIO carries an RDS "STR" frame:
`<argc>:` + argc fields `STR:<len>:<value>`. The frame is parsed strictly
(argc, every length checked against the bytes); a malformed frame gets an RDS
error. FILEIO READ (fields: path, "READ", "", "") resolves the path against
the ColdFusion working directory of a small fake filesystem.

COLDFUSION_MODE:
  vuln     RDS auth off, path not canonicalised: ../ escapes the RDS root
           → `1:<len>:<file>` for an existing file, `-1:` error otherwise
  patched  RDS auth off, fixed release: `..` and absolute paths rejected
  auth     RDS authentication on: every request → -100 authentication error
  blanket  answers every FILEIO request with the same /etc/passwd + win.ini
           (a blanket responder / honeypot — the feed's control must catch it)
COLDFUSION_OS: linux (default) | windows — which system files exist.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COLDFUSION_MODE", "patched")
OS = os.environ.get("COLDFUSION_OS", "linux")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "cfuser:x:1000:1000::/opt/coldfusion2023:/bin/sh\n"
)
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"

if OS == "windows":
    CWD = "/coldfusion2023/cfusion/bin"          # C:\ColdFusion2023\cfusion\bin
    FILES = {"/windows/win.ini": WININI}
else:
    CWD = "/opt/coldfusion2023/cfusion/bin"
    FILES = {"/etc/passwd": PASSWD}
RDS_ROOT = posixpath.normpath(posixpath.join(CWD, "../wwwroot"))
FILES[RDS_ROOT + "/index.cfm"] = "<cfoutput>Hello</cfoutput>\n"

AUTH_ERR = "-100:Unable to authenticate on RDS server using current security information."


def parse_frame(body):
    """Return the list of STR values, or None when the frame is malformed."""
    try:
        head, rest = body.split(":", 1)
        argc = int(head)
    except ValueError:
        return None
    fields = []
    for _ in range(argc):
        if not rest.startswith("STR:"):
            return None
        rest = rest[4:]
        try:
            n, rest = rest.split(":", 1)
            n = int(n)
        except ValueError:
            return None
        if n < 0 or len(rest) < n:
            return None
        fields.append(rest[:n])
        rest = rest[n:]
    if rest:
        return None
    return fields


def rds_ok(data):
    return f"1:{len(data)}:{data}"


def resolve(path):
    p = path.replace("\\", "/")
    if OS == "windows":
        p = p.lower()
        if len(p) > 1 and p[1] == ":":
            p = p[2:]
    if not p.startswith("/"):
        p = posixpath.join(CWD, p)
    return posixpath.normpath(p)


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
        if self.path.split("?", 1)[0] == "/CFIDE/main/ide.cfm":
            self._send(200, "")
            return
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        route, _, query = self.path.partition("?")
        params = dict(kv.partition("=")[::2] for kv in query.split("&") if kv)
        if route != "/CFIDE/main/ide.cfm" or params.get("ACTION", "").upper() != "FILEIO":
            self._send(404, "Not found")
            return
        if MODE == "auth":
            self._send(200, AUTH_ERR)
            return
        fields = parse_frame(body)
        if fields is None or len(fields) < 2:
            self._send(200, "-1:Invalid RDS request")
            return
        path, op = fields[0], fields[1].upper()
        if op != "READ":
            # The mock never writes; other operations are not modelled.
            self._send(200, "-1:Unsupported file operation")
            return
        if MODE == "blanket":
            self._send(200, rds_ok(PASSWD + WININI))
            return
        target = resolve(path)
        if MODE != "vuln":
            raw = path.replace("\\", "/")
            if ".." in raw.split("/") or raw.startswith("/") or (len(raw) > 1 and raw[1] == ":") \
                    or not target.startswith(RDS_ROOT + "/"):
                self._send(200, "-1:Access denied: the path is outside the RDS root")
                return
        if target in FILES:
            self._send(200, rds_ok(FILES[target]))
        else:
            self._send(200, f"-1:java.io.FileNotFoundException: {path} (No such file or directory)")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
