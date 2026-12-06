#!/usr/bin/env python3
"""Apache Struts 2 file-upload mock for CVE-2023-50164 (S2-066).

Emulates a Struts action at /upload.action whose `upload` File property is
saved by the action under <webroot>/uploads/<uploadFileName>. The traversal in
the multipart filename itself is always stripped (as on every real version).

STRUTS_50164_MODE:
  vuln    — Struts <= 2.5.32 / 6.3.0.1: request parameters are case-sensitive.
            The part `Upload` yields `UploadFileName` (path stripped); a form
            field `uploadFileName` is a second parameter, applied after it in
            sorted order, so `../x.jsp` lands in the webroot. Files ending in
            .jsp are "executed" on GET: the mock evaluates the
            `out.print("NOCTIS" + (a + b) + "END")` scriptlet and deletes the
            file, like the feed's self-deleting JSP.
  patched — Struts 2.5.33 / 6.3.0.2: parameters are case-insensitive, so the
            interceptor's stripped name replaces `uploadFileName`. The S2-067
            `top.UploadFileName` override still works here (as on the real
            release), so the feed must not fire on that variant alone.
  static  — vulnerable traversal, but the written file is served as plain text
            (a server that stores the upload and does not run JSP): the feed
            must stay silent because the computed sum never appears.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("STRUTS_50164_MODE", "patched")
FILES = {}  # webroot-relative path -> bytes

JSP_SUM = re.compile(rb'out\.print\("NOCTIS" \+ \((\d+) \+ (\d+)\) \+ "END"\)')


def parse_multipart(body, ctype):
    m = re.search(r'boundary=([^;]+)', ctype or "")
    if not m:
        return [], {}
    bnd = b"--" + m.group(1).strip().strip('"').encode()
    files, params = [], {}
    for part in body.split(bnd)[1:]:
        if part.startswith(b"--"):
            break
        part = part[2:] if part.startswith(b"\r\n") else part
        head, _, data = part.partition(b"\r\n\r\n")
        if data.endswith(b"\r\n"):
            data = data[:-2]
        disp = head.decode("latin-1")
        name = re.search(r'name="([^"]*)"', disp)
        fname = re.search(r'filename="([^"]*)"', disp)
        if not name:
            continue
        if fname:
            files.append((name.group(1), fname.group(1), data))
        else:
            params[name.group(1)] = data.decode("latin-1")
    return files, params


def prop(name):
    """OGNL-style property: `top.` is the action itself, first letter lowercased."""
    if name.startswith("top."):
        name = name[4:]
    return name[:1].lower() + name[1:]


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

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if self.path.split("?")[0] not in ("/upload.action", "/upload"):
            self._send(404, "Not found")
            return
        files, params = parse_multipart(body, self.headers.get("Content-Type"))
        action = {}
        content = None
        for field, fname, data in files:
            if prop(field) == "upload":
                content = data
            key = field + "FileName"
            if MODE == "patched":
                # Case-insensitive HttpParameters: the interceptor's value
                # replaces any user parameter differing only in case.
                for k in [k for k in params if k.lower() == key.lower()]:
                    del params[k]
            params[key] = posixpath.basename(fname.replace("\\", "/"))
        for key in sorted(params):
            action[prop(key)] = params[key]
        name = action.get("uploadFileName")
        if content is None or not name:
            self._send(200, "<html><body><h1>Upload</h1><form>…</form></body></html>")
            return
        dest = posixpath.normpath(posixpath.join("uploads", name))
        if dest.startswith(".."):
            self._send(500, "<html><body>HTTP Status 500</body></html>")
            return
        FILES[dest] = content
        self._send(200, "<html><body><h1>Upload successful</h1></body></html>")

    def do_GET(self):
        path = posixpath.normpath(self.path.split("?")[0].lstrip("/"))
        data = FILES.get(path)
        if data is None:
            self._send(404, "Not found")
            return
        if MODE != "static" and path.endswith(".jsp"):
            m = JSP_SUM.search(data)
            del FILES[path]
            out = "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2))) if m else ""
            self._send(200, out)
            return
        self._send(200, data, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
