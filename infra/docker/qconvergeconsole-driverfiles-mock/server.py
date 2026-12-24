#!/usr/bin/env python3
"""Marvell QConvergeConsole 5.5.0.78 driver-file methods (CVE-2025-6803, 6804, 6806, 6807).

PRODUCT=other serves an unrelated site. The patched mode protects the console like the Security Login option does.
ECHO=all makes the RPC servlet hand back whatever path it is asked about (a catch-all server). Files live in memory.
"""
import io
import os
import posixpath
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
OTHER = os.environ.get("PRODUCT") == "other"
ECHO = os.environ.get("ECHO") == "all"
ROOT = "/QConvergeConsole/"
MODULE = ROOT + "com.qlogic.qms.hba.gwt.Main/"
BASE = "webapps/QConvergeConsole"
# Tomcat started outside its own directory makes the console use an absolute web directory.
ABSOLUTE = os.environ.get("BASEDIR") == "absolute"
CWD = "/tmp" if ABSOLUTE else "/opt/tomcat"
WEB = "/opt/tomcat/webapps/QConvergeConsole"
PREFIX = WEB if ABSOLUTE else BASE
if os.environ.get("TARGET_OS") == "windows":
    SYSTEM = {"/Windows/win.ini": b"; for 16-bit app support\n[fonts]\n", "C:/Windows/win.ini": b""}
else:
    SYSTEM = {"/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\n"}
FILES = {}
PAGE = ("<html><head><meta name='gwt:module' content='com.qlogic.qms.hba.gwt.Main=com.qlogic.qms.hba.gwt.Main'>"
        "<title>QConvergeConsole</title></head><body></body></html>")


def resolve(path):
    """The product prefixes its web directory, so "../" climbs out of it."""
    return posixpath.normpath(posixpath.join(WEB, path))


def archive_of(name, data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return out.getvalue()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self, value):
        self._send(200, f'//OK[1,["{value}"],0,7]', "application/json")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if OTHER:
            return self._send(200, "<html><head><title>Another product</title></head></html>")
        if url.path == ROOT:
            return self._send(200, PAGE)
        if VULN and url.path == MODULE + "QLogicDownloadServlet":
            query = dict(urllib.parse.parse_qsl(url.query))
            name = posixpath.join(query.get("folder", ""), query.get("file", ""))
            data = FILES.pop(posixpath.normpath(posixpath.join(CWD, name)), b"")
            if ECHO:
                data = archive_of("passwd", b"root:x:0:0:\n")
            return self._send(200, data, "application/octet-stream")
        stored = FILES.get(resolve(url.path[len(ROOT):])) if url.path.startswith(ROOT) else None
        if stored is not None:
            return self._send(200, stored, "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if OTHER or self.path != MODULE + "gwttestservice":
            return self._send(404, "Not found")
        if not VULN:
            return self._send(200, "<html><form action='j_security_check'></form></html>")
        # 7|0|count|string table|1|2|3|4|parameter count|type indexes|values|
        fields = body.split("|")
        count = int(fields[2])
        table, rest = fields[3:3 + count], fields[3 + count:]
        params = int(rest[4])
        types = [table[int(i) - 1] for i in rest[5:5 + params]]
        args = [v == "1" if t == "Z" else table[int(v) - 1]
                for t, v in zip(types, rest[5 + params:5 + 2 * params])]
        method = table[3]
        if method == "getDriverTmpPath":
            return self._reply(args[0] if ECHO or args[0] in SYSTEM else "")
        if method in ("compressDriverFiles", "compressFirmwareDumpFiles"):
            source = resolve(args[1])
            data = SYSTEM.get(source, FILES.get(source))
            if ECHO:
                return self._reply(f"{PREFIX}/{args[0]}")
            if data is None:
                return self._reply("")
            if method == "compressFirmwareDumpFiles" and args[2]:
                return self._send(500, "cleanAfterwards deletes the source")
            FILES[resolve(args[0])] = archive_of(posixpath.basename(source), data)
            return self._reply(f"{PREFIX}/{args[0]}")
        if method == "decryptFile":
            source, target = args
            if ".." not in source and posixpath.dirname(resolve(target)) == resolve("."):
                FILES.setdefault(resolve(target), b"")
            return self._reply(target)
        return self._send(500, "Unknown method")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
