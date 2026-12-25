#!/usr/bin/env python3
"""HybridAuth installer, Simple E-Document, Kordil EDMS, ClipBucket 2.6 and Kaseya VSA mock.

LOT2487_MODE: vuln | patched, plus look-alikes that must stay clean:
readonly (installer says config.php is not writable), open (upload.php shows its form to anyone),
login (Kordil add-user page asks for a login), noexec (uploads are stored but never executed),
catchall (every .asp page answers 500 with a session cookie).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from mocklib import serve

MODE = os.environ.get("LOT2487_MODE", "patched")
VULN = MODE != "patched"
FILES = {}


def run(source):
    """Stand-in for the PHP/ASP interpreter: evaluates the one product the probe prints."""
    if MODE == "noexec":
        return source
    m = re.search(r'"NOCTIS"\s*[.&]\s*\((\d+)\*(\d+)\)', source)
    return "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookie=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def _part(self, field):
        """(filename, content) of a multipart file field, or (None, None)."""
        raw = self._body()
        m = re.search(r'name="%s"; filename="([^"]*)"\r\n(?:[^\r\n]+\r\n)*\r\n(.*?)\r\n--' % field, raw, re.S)
        return (m.group(1), m.group(2)) if m else (None, None)

    def do_GET(self):
        url = urlparse(self.path)
        path, cookie = url.path, self.headers.get("Cookie", "")
        if path in FILES:
            src = FILES[path]
            if MODE != "noexec":
                del FILES[path]
            return self._send(200, run(src))
        if path == "/":
            version = "2.6" if VULN else "2.7.0.5"
            return self._send(200, "<html><head><!-- ClipBucket version %s --></head><body></body></html>" % version)
        if path == "/hybridauth/install.php" and VULN:
            warn = ("<p><strong>Error: </strong> HybridAuth configuration file <span>config.php</span> "
                    "must be <b >WRITABLE</b> in order for the installer to work.</p>") if MODE == "readonly" else ""
            return self._send(200, "<html><head><title>HybridAuth Installer</title></head><body>" + warn
                              + '<h1 style="margin-bottom: 15px;">HybridAuth 2.2.2 Installer</h1></body></html>')
        if path == "/upload.php":
            allowed = MODE == "open" or (VULN and "access=3" in cookie)
            if not allowed:
                return self._send(200, "<html><head><title>simple e-document</title></head><body>You have no access.")
            return self._send(200, '<html><head><title>simple e-document</title></head><body><b>simple e-document'
                              '</b><form action="upload.php?op=newin" method="POST"><input type="file" '
                              'name="fileupload"></form></body></html>')
        if path == "/global_group_login.php":
            version = "v2.2.60rc3" if VULN else "v2.2.61"
            return self._send(200, '<center><font face="Arial" size="2">Kordil EDMS %s</font></center>' % version)
        if path == "/users_add.php":
            if MODE == "vuln":
                return self._send(200, '<Form name="qs_add_form" method="post" action="./users_add.php"><input type="file" name="upload_fd31"></form>')
            return self._send(200, "<form>Please log in</form>")
        if path.startswith("/SystemTab/"):
            session = "ASPSESSIONIDQQABCDEF=KLMNOPQRSTUVWXYZABCDEFGH; path=/"
            if MODE == "catchall" or (VULN and path == "/SystemTab/uploadImage.asp"):
                return self._send(500, "An error occurred on the server.", cookie=session)
        self._send(404, "Not found")

    def do_POST(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        cookie = self.headers.get("Cookie", "")
        if VULN and url.path == "/upload.php" and "access=3" in cookie:
            name, content = self._part("fileupload")
            if name:
                FILES["/in/" + name] = content
                return self._send(200, "folder to use: in<br><b>file uploaded!</b>")
        if VULN and url.path == "/admin_area/charts/ofc-library/ofc_upload_image.php":
            name = os.path.basename(query.get("name", [""])[0])
            content = self._body()
            FILES["/admin_area/charts/tmp-upload-images/" + name] = content
            return self._send(200, "Saving your image to: ../tmp-upload-images/" + name)
        if VULN and url.path == "/SystemTab/uploadImage.asp" and "ASPSESSIONID" in cookie:
            _, content = self._part("uploadFile")
            name = unquote(query.get("filename", [""])[0]).replace("\\", "/").rsplit("/", 1)[-1]
            if content and name:
                FILES["/" + name] = content
                return self._send(200, "OK")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
