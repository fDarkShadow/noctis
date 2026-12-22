#!/usr/bin/env python3
"""Mock Untangle NG Firewall Captive Portal custom page upload (no CVE).

POST /capture/handler.py/custom_upload   multipart: upload_file (ZIP) + appid
POST /capture/handler.py/custom_remove   form: custom_file + appid
GET  /capture/custom_<appid>/custom.py   mod_python publisher: index(req, **query)

UNTANGLE_UPLOAD_MODE
  vuln     the upload is accepted without a login, custom.py is run on GET
  static   same upload, but custom.py is served as text (no Python handler)
  patched  the upload is refused (403)
"""
import io
import os
import re
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UNTANGLE_UPLOAD_MODE", "patched")
FILES = {}  # appid -> {name: bytes}


def _parts(body, ctype):
    out = {}
    m = re.search(r'boundary=([^;]+)', ctype)
    if not m:
        return out
    for part in body.split(b"--" + m.group(1).strip().strip('"').encode()):
        head, sep, content = part.partition(b"\r\n\r\n")
        n = re.search(rb'name="([^"]+)"', head)
        if sep and n:
            out[n.group(1).decode()] = content[:-2] if content.endswith(b"\r\n") else content
    return out


class Req:
    content_type = ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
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
        if MODE == "patched" and path.startswith("/capture/handler.py/"):
            self._send(403, "Forbidden")
            return
        ctype = self.headers.get("Content-Type", "")
        if path == "/capture/handler.py/custom_upload":
            f = _parts(data, ctype)
            appid = f.get("appid", b"").decode()
            FILES[appid] = {}
            try:
                zf = zipfile.ZipFile(io.BytesIO(f.get("upload_file", b"")))
                if zf.testzip() is not None:
                    raise zipfile.BadZipFile("crc")
                names = zf.namelist()
                if "custom.py" not in names and "custom.html" not in names:
                    self._send(200, '{success:false,msg:"The uploaded ZIP file does not contain custom.html or custom.py",filename:""}')
                    return
                for i in zf.infolist():
                    FILES[appid][i.filename] = zf.read(i)
            except zipfile.BadZipFile:
                self._send(200, '{success:false,msg:"custom.zip is not a valid ZIP file",filename:""}')
                return
            self._send(200, '{success:true,msg:"Extracted files and directories (1, 0, custom.zip)",filename:"custom.zip"}')
        elif path == "/capture/handler.py/custom_remove":
            q = parse_qs(data.decode("latin-1"))
            FILES[q.get("appid", [""])[0]] = {}
            self._send(200, '{success:true,msg:"Removed files and directories. (1,0)",filename:""}')
        else:
            self._send(404, "Not found")

    def do_GET(self):
        u = urlsplit(self.path)
        m = re.fullmatch(r"/capture/custom_([^/]+)/(.+)", u.path)
        if not m or m.group(2) not in FILES.get(m.group(1), {}):
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        src = FILES[m.group(1)][m.group(2)]
        if MODE == "vuln" and m.group(2).endswith(".py"):
            ns = {}
            exec(src.decode(), ns)  # mock of mod_python.publisher
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            self._send(200, str(ns["index"](Req(), **q)), ct="text/plain")
        else:
            self._send(200, src, ct="text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
