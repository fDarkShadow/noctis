#!/usr/bin/env python3
"""Mock Commvault Command Center — deployServiceCommcell.do zip upload with
path traversal in servicePack (CVE-2025-34028).

The real handler (watchTowr write-up and PoC) is reachable without
authentication. It takes a multipart request (servicePack, version, and a zip
"file" part), prefixes servicePack with "SP", stores the zip as
ContentStore/Apache/conf/ccPackages/SP<servicePack>/dist-cc.zip and unzips it
into ContentStore/AdminConsole/dist-cc-sps/SP<servicePack>.tmp/dist-cc (paths
joined lexically, as Windows does). servicePack is not checked for "../", so
"/../../../Reports/MetricsUpload/<dir>/" lands the extracted files in
ContentStore/Reports, the Reports web application served at /reports/, where
the web server compiles and runs JSPs (and the zip copy in
ContentStore/Apache/Reports/MetricsUpload/<dir>/).
A GET of the handler answers with a <cv:cvMessages> document (the check the
watchTowr PoC uses to recognise Commvault).

The install is Windows in the advisory, so paths are matched
case-insensitively ("Reports" on disk, "/reports/" in the URL).

Modes (COMMVAULT_MODE):
  vuln     — unsafe join; a .jsp under /reports/ is "executed" on GET: the mock
             evaluates the out.print("NOCTIS" + (parseLong(a) + parseLong(b)) +
             "END") line with the request's a/b query values, as the JSP
             engine would, and honours the JSP's clean-up of the directory
             named by the t query value (only when its parent is MetricsUpload)
             and of the matching package copy under Apache/Reports.
  static   — same unsafe extraction, but serves the file as plain text (no JSP
             engine): the GET returns the uploaded source, never the sum.
  patched  — fixed build (11.38.20+). The fix itself is not documented; the
             mock reduces servicePack to its last path element, so the package
             stays in the package directories and the GET answers 404.
"""
import io
import os
import posixpath
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("COMMVAULT_MODE", "patched")

CS = "/contentstore"
ZIP_DIR = CS + "/apache/conf/ccpackages"
PKG_DIR = CS + "/adminconsole/dist-cc-sps"
REPORTS = CS + "/reports"
ZIP_COPY = CS + "/apache/reports"

# lowercased path -> bytes; a tiny in-memory, case-insensitive file system
FILES = {}

JSP_SUM = (
    'out.print("NOCTIS" + (Long.parseLong(request.getParameter("a")) + '
    'Long.parseLong(request.getParameter("b"))) + "END");'
)

CV_MESSAGES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="no" ?>'
    '<cv:cvMessages xmlns:cv="commvault.com/messages">'
    '<errList errLogMessage="Invalid request" errorCode="1"></errList>'
    '</cv:cvMessages>'
)
CV_OK = (
    '<?xml version="1.0" encoding="UTF-8" standalone="no" ?>'
    '<cv:cvMessages xmlns:cv="commvault.com/messages"></cv:cvMessages>'
)


def _parts(body, ctype):
    """Return {name: bytes} of a multipart/form-data body."""
    out = {}
    if "boundary=" not in ctype:
        return out
    boundary = ctype.split("boundary=", 1)[1].split(";")[0].strip().strip('"')
    for part in body.split(b"--" + boundary.encode()):
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep or b'name="' not in head:
            continue
        name = head.split(b'name="', 1)[1].split(b'"', 1)[0].decode()
        out[name] = content[:-2] if content.endswith(b"\r\n") else content
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Commvault WebServer")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_POST(self):
        path = urlsplit(self.path).path
        data = self._body()
        if path != "/commandcenter/deployServiceCommcell.do":
            self._send(404, "<html><body>Not found</body></html>", ct="text/html")
            return
        parts = _parts(data, self.headers.get("Content-Type", ""))
        sp = parts.get("servicePack", b"").decode("utf-8", "replace")
        if MODE == "patched":
            sp = posixpath.basename(sp.replace("\\", "/").rstrip("/"))
        sp = "SP" + sp
        dest = posixpath.normpath(PKG_DIR + "/" + sp + ".tmp/dist-cc").lower()
        zcopy = posixpath.normpath(ZIP_DIR + "/" + sp + "/dist-cc.zip").lower()
        FILES[zcopy] = parts.get("file", b"")
        try:
            # testzip() checks every entry's CRC, as java.util.zip does.
            zf = zipfile.ZipFile(io.BytesIO(parts.get("file", b"")))
            if zf.testzip() is not None:
                raise zipfile.BadZipFile("crc")
            for info in zf.infolist():
                if info.is_dir():
                    continue
                key = posixpath.normpath(dest + "/" + info.filename).lower()
                FILES[key] = zf.read(info)
        except (zipfile.BadZipFile, ValueError):
            self._send(200, CV_MESSAGES)
            return
        self._send(200, CV_OK)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/commandcenter/deployServiceCommcell.do":
            self._send(200, CV_MESSAGES)
            return
        if not u.path.lower().startswith("/reports/"):
            self._send(404, "<html><body>Not found</body></html>", ct="text/html")
            return
        key = posixpath.normpath(REPORTS + u.path[len("/reports"):]).lower()
        if not key.startswith(REPORTS + "/") or key not in FILES:
            self._send(404, "<html><body>Not found</body></html>", ct="text/html")
            return
        src = FILES[key].decode("utf-8", "replace")
        if MODE == "vuln" and key.endswith(".jsp"):
            q = parse_qs(u.query)
            out = ""
            if JSP_SUM in src:
                try:
                    out = "NOCTIS%dEND" % (int(q["a"][0]) + int(q["b"][0]))
                except (KeyError, ValueError):
                    out = ""
            # The JSP removes the directory named t when its parent is
            # MetricsUpload, else only its own file.
            t = q.get("t", [""])[0].lower()
            top = REPORTS + "/metricsupload/" + t + "/"
            if len(t) >= 12 and key.startswith(top):
                copy = ZIP_COPY + "/metricsupload/" + t + "/"
                for k in [k for k in FILES if k.startswith((top, copy))]:
                    FILES.pop(k, None)
            else:
                FILES.pop(key, None)
            self._send(200, out, ct="text/html")
        else:
            self._send(200, src, ct="text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
