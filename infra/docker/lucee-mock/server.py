#!/usr/bin/env python3
"""Lucee Administrator mock — CVE-2021-21307 (imgProcess.cfm path traversal write).

vuln:    POST /lucee/admin/imgProcess.cfm?file=<f> stores `imgSrc` under the
         (traversal-resolved) name; a template that lands in the context dir is
         then served under /lucee/<name>.cfm. The mock "runs" it like Lucee does
         for the benign probe: `<cfoutput>NOCTIS#(A*B)#</cfoutput>` prints
         NOCTIS<A*B>, and a <cffile action="delete" ...getCurrentTemplatePath()>
         removes the template after the run.
patched: imgProcess.cfm answers 404 (5.3.7.47 behaviour); nothing is written.
"""
import os
import posixpath
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("LUCEE_MODE", "patched") == "vuln"

# Mirrors the real layout: {temp-directory}/admin-ext-thumbnails/ sits three
# levels below the directory that holds `context/` (served as /lucee/).
THUMB_DIR = "/srv/lucee-server/context/temp/admin-ext-thumbnails"

FILES = {}
LOCK = threading.Lock()

EXPR = re.compile(r"<cfoutput>(.*?)</cfoutput>", re.S)
MUL = re.compile(r"#\(\s*(\d+)\s*\*\s*(\d+)\s*\)#")


def _write_path(name):
    return posixpath.normpath(THUMB_DIR + "/" + name)


def _web_path(rel):
    # /lucee/<rel> is served from <lucee-server>/context/<rel>; the traversal
    # temp/admin-ext-thumbnails/../../../context/<f> resolves to that directory.
    return posixpath.normpath("/srv/lucee-server/context/" + rel)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def _missing(self, path):
        self._send(404, "<title>Lucee 5.3.7.47 Error (missinginclude)</title>"
                        "Page [%s] not found" % path)

    def _run_template(self, src):
        out = []
        for block in EXPR.findall(src):
            out.append(MUL.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), block))
        return "".join(out), "getCurrentTemplatePath()" in src and 'action="delete"' in src

    def _handle(self, method):
        u = urlsplit(self.path)
        path = u.path
        if path == "/lucee/admin/imgProcess.cfm":
            if not VULN_MODE:
                return self._missing(path)
            body = self._body() if method == "POST" else ""
            fname = (parse_qs(u.query).get("file") or [""])[0]
            src = (parse_qs(body).get("imgSrc") or [""])[0]
            if fname:
                with LOCK:
                    FILES[_write_path(fname)] = src
            return self._send(200, "\n\t\n")
        if path.startswith("/lucee/") and path.endswith(".cfm") and path != "/lucee/admin/imgProcess.cfm":
            key = _web_path(unquote_plus(path[len("/lucee/"):]))
            with LOCK:
                src = FILES.get(key)
            if src is None:
                return self._missing(path)
            out, self_delete = self._run_template(src)
            if self_delete:
                with LOCK:
                    FILES.pop(key, None)
            return self._send(200, out)
        if path in ("/", "/lucee/admin/server.cfm"):
            return self._send(200, "<title>Lucee</title>Lucee 5.3.7")
        return self._missing(path)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
