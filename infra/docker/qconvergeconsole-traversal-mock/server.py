#!/usr/bin/env python3
"""Marvell QConvergeConsole 5.5.0.78 file methods (CVE-2025-6793, 6795, 6798, 6805, 8426).

MODE=vuln serves the console without a login, MODE=patched with the Security Login option. PRODUCT=other is an
unrelated site, CATCHALL=on answers every call with the same file size. Files live in memory.
"""
import io
import os
import posixpath
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

LOGIN = os.environ.get("MODE", "patched") != "vuln"
OTHER = os.environ.get("PRODUCT") == "other"
CATCHALL = os.environ.get("CATCHALL") == "on"
ROOT = "/QConvergeConsole/"
MODULE = ROOT + "com.qlogic.qms.hba.gwt.Main/"
BASE = "webapps/QConvergeConsole/"
HOME = "/usr/local/tomcat/"
FILES = {HOME.rstrip("/") + "/conf/web.xml": b"<web-app/>", "/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\n"}
PAGE = ("<html><head><meta name='gwt:module' content='com.qlogic.qms.hba.gwt.Main=com.qlogic.qms.hba.gwt.Main'>"
        "<title>QConvergeConsole</title></head><body></body></html>")


def resolve(path):
    """Absolute form of a path, relative ones starting at the Tomcat directory."""
    return posixpath.normpath(path if path.startswith("/") else HOME + path)


def call(method, args):
    """The GWT-RPC reply of one method of the console."""
    if method == "saveAsText":
        folder, name, data = args
        if ".." not in name:
            FILES[resolve(folder + "/" + name)] = data
        return f'//OK[1,["{name}"],0,7]'
    if method == "getFileUploadSize":
        return f"//OK[{len(FILES.get(resolve(args[0]), b'')) if args[0] else 0},[],0,7]"
    if method == "deleteAppFile":
        FILES.pop(resolve(args[0] + args[1]), None)
        return "//OK[0,[],0,7]"
    if method == "deleteEventLogFile":
        status = 0 if FILES.pop(resolve(BASE + "logs/" + args[0]), None) is not None else -1
        return f'//OK[{status},1,["java.lang.Integer/3438268394"],0,7]'
    if method == "compressConfigFiles":
        name, folder = args
        prefix = resolve(folder) + "/"
        found = [p for p in FILES if folder and p.startswith(prefix)]
        if not found:
            return '//OK[1,[""],0,7]'
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for path in found:
                archive.writestr(path[len(prefix):], FILES.pop(path))
        out = HOME + BASE + "/" + name
        FILES[resolve(out)] = buffer.getvalue()
        return f'//OK[1,["{out}"],0,7]'
    return '//EX[1,["com.google.gwt.user.client.rpc.IncompatibleRemoteServiceException"],0,7]'


def parse(body):
    """Method name and arguments of a GWT-RPC request."""
    parts = body.split("|")
    count = int(parts[2])
    table, rest = parts[3:3 + count], parts[3 + count:-1]
    number = int(rest[4])
    types = [table[int(i) - 1] for i in rest[5:5 + number]]
    values = rest[5 + number:]
    args = []
    for kind in types:
        if kind == "I":
            args.append(int(values.pop(0)))
        elif kind.startswith("[B"):
            values.pop(0)
            length = int(values.pop(0))
            args.append(bytes(int(values.pop(0)) for _ in range(length)))
        else:
            args.append(table[int(values.pop(0)) - 1])
    return table[3], args


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if OTHER:
            return self._send(200, "<html><head><title>Another product</title></head></html>")
        if url.path == ROOT:
            return self._send(200, PAGE)
        if url.path == MODULE + "QLogicDownloadServlet":
            if LOGIN:
                return self._send(200, "<html><form action='j_security_check'></form></html>")
            query = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
            folder, name = query.get("folder"), query.get("file")
            if folder is None or name is None:
                return self._send(200, "")
            data = FILES.pop(resolve(folder + "/" + name if folder else name), b"")
            return self._send(200, data, "text/plain", [("Content-disposition", f'attachment;filename="{name}"')])
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if OTHER or self.path != MODULE + "gwttestservice":
            return self._send(404, "Not found")
        if CATCHALL:
            return self._send(200, "//OK[926,[],0,7]", "application/json")
        if LOGIN:
            return self._send(200, "<html><form action='j_security_check'></form></html>")
        try:
            method, args = parse(body)
            reply = call(method, args)
        except (IndexError, ValueError):
            return self._send(500, "Bad request")
        return self._send(200, reply, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
