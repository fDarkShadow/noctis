#!/usr/bin/env python3
"""Umbraco 4.x codeEditorSave.asmx, WP-Property uploadify.php and ProjectPier upload_file.php.

LU_PRODUCT: umbraco | wpproperty | projectpier. LU_MODE: vuln | patched | echo (reflects the request body) |
noexec (stores uploads, serves them as text)."""
import os
import posixpath
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("LU_PRODUCT", "umbraco")
MODE = os.environ.get("LU_MODE", "patched")
WPP = "/wp-content/plugins/wp-property/third-party/uploadify/"
STORED = {}
WSDL = ('<?xml version="1.0"?><wsdl:definitions targetNamespace="http://tempuri.org/">'
        '<wsdl:operation name="SaveCss"/><wsdl:operation name="SaveDLRScript"/></wsdl:definitions>')


def run_php(source):
    """Stand-in for PHP: computes the product the uploaded probe prints."""
    found = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", source)
    return f"NOCTIS{int(found.group(1)) * int(found.group(2))}END" if found else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        head = f"Content-Type: {self.headers.get('Content-Type', '')}\r\n\r\n".encode()
        fields, files = {}, {}
        for part in BytesParser(policy=default).parsebytes(head + raw).iter_parts():
            name = part.get_param("name", header="content-disposition")
            content = part.get_payload(decode=True).decode(errors="replace")
            if part.get_filename() is None:
                fields[name] = content
            else:
                files[name] = (part.get_filename(), content)
        return raw.decode(errors="replace"), fields, files

    def do_GET(self):
        path = self.path.split("?")[0]
        if PRODUCT == "umbraco":
            if path == "/":
                version = "4.6" if MODE == "vuln" else "4.7"
                return self._send(200, "<html>Home</html>", headers={"X-Umbraco-Version": version})
            if self.path == "/umbraco/webservices/codeEditorSave.asmx?WSDL":
                return self._send(200, WSDL, "text/xml")
        if path in STORED:
            source = STORED[path]
            if MODE == "vuln" and source.startswith("<?php"):
                del STORED[path]
                return self._send(200, run_php(source))
            return self._send(200, source, "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        raw, fields, files = self._form()
        if MODE == "patched":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, raw, "text/plain")
        if PRODUCT == "wpproperty" and self.path == WPP + "uploadify.php" and "Filedata" in files:
            name, content = files["Filedata"]
            folder = fields.get("folder", "")
            target = posixpath.normpath(folder + "/" + name)
            warning = ""
            if folder.startswith("/noctis-absent-"):
                warning = (f"<br />\n<b>Warning</b>: move_uploaded_file(/var/www{target}): Failed to open stream in "
                           "<b>uploadify.php</b> on line <b>40</b><br />\n")
            else:
                STORED[target] = content
            return self._send(200, warning + target)
        if PRODUCT == "projectpier" and self.path == "/tools/upload_file.php":
            name, content = files.get("file", ("", ""))
            folder = ("./upload/" + fields.get("folder", "")).rstrip("/")
            part = fields.get("part", "")
            stored = f"{folder}/{name}-{int(part or 0):04d}"
            if name:
                STORED[posixpath.normpath("/tools/" + stored)] = content
            return self._send(200, ("0" if name else "") + " " + stored, "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
