#!/usr/bin/env python3
"""Lot 2060 (2025) mocks. LOT2060_PRODUCT: ticketbai, fileprovider or novelsat.
LOT2060_VARIANT: prefix (under /wordpress), other (another product), echo (reflects the request),
loggedout (novelsat with no administrator session)."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT2060_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT2060_PRODUCT", "")
VARIANT = os.environ.get("LOT2060_VARIANT", "")
PREFIX = "/wordpress" if VARIANT == "prefix" else ""


def ticketbai_js():
    token = "" if VULN else ", _wpnonce: ftba_vars.nonce"
    name = "other_verpdf" if VARIANT == "other" else "ftba_verpdf"
    return ("function %s(postid){\n jQuery.ajax({type: \"POST\", url: \"\", data: { action: 'verpdf', postid: postid },"
            " success: function(data) {\n  jQuery.ajax({type: \"POST\", url: \"\", data: { action: 'delpdf', basepdf:"
            " basepdf%s }});\n }});\n}\n") % (name, token)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in extra:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if PRODUCT == "ticketbai" and url.path == PREFIX + "/wp-content/plugins/wp-ticketbai/js/FTBAI_verpdf.js":
            return self._send(200, ticketbai_js(), "application/javascript")
        if PRODUCT == "fileprovider" and url.path == PREFIX + "/wp-admin/admin-ajax.php":
            query = urllib.parse.parse_qs(url.query)
            if query.get("action") == ["dfp_download_file"]:
                file_id = query.get("fileId", [""])[0]
                if VARIANT == "other":
                    return self._send(400, "0")
                if VARIANT == "echo":
                    name = file_id
                elif VULN and file_id == "0 UNION SELECT CONCAT(0x302d2d202f6e6f63746973,1337*3)":
                    name = "noctis4011"
                else:
                    name = ""
                return self._send(200, "", "application/octet-stream",
                                  [("Content-Disposition", 'attachment; filename="%s"' % name)])
        if PRODUCT == "novelsat" and url.path == "/":
            title = "Another modem" if VARIANT == "other" else "NovelSat NS3000"
            return self._send(200, "<html><head><title>%s</title></head><body>Login</body></html>" % title)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if PRODUCT == "novelsat" and self.path == "/query.fcgi":
            if VARIANT == "echo":
                return self._send(200, "<html>system_users;" + body + ":end;</html>")
            if body == "form_state=1&form_name=system_users" and VARIANT != "loggedout":
                if VULN:
                    return self._send(200, "system_users;admin;1;\n:end;", "text/plain")
                return self._send(401, "session required", "text/plain")
            return self._send(200, "nologin", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
