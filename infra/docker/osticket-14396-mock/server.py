#!/usr/bin/env python3
# Mock for osTicket 1.10 / 1.10.1 file.php (CVE-2017-14396), installed at the web root.
#
#   vuln    : osTicket 1.10 — file.php passes $_GET['key'] to AttachmentFile::lookup();
#             a PHP array (key[<name>]=v) becomes ORM filter criteria and <name> lands
#             in the query as a column name. The mock evaluates the one injected shape
#             the feed sends: id`=1 AND A=B#  — the condition decides whether the file
#             (id 1) is found; a found file with a bad signature answers
#             422 Unprocessable Entity (the status the NVT keys on), no file answers 404.
#   patched : osTicket 1.10.1 — file.php calls lookupByHash(), which takes a string key
#             only: an array key (or any unknown key) answers 404 "Unknown or invalid file".
#   always422 : a front end that answers 422 to every file.php request with an array key
#             (true and false alike) — the feed must not report it.
import os
import re
from urllib.parse import urlsplit, parse_qsl
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OSTICKET_MODE", "patched")

INJ = re.compile(r"^id`=1 AND (\d+)=(\d+)#$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", reason=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/file.php":
            self._file(parse_qsl(u.query, keep_blank_values=True))
        elif u.path in ("/", "/index.php"):
            self._send(200, "<html><head><title>osTicket :: Support Ticket System</title></head>"
                            "<body>Powered by osTicket</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self): self.do_GET()

    def _file(self, params):
        array_key = [(k, v) for k, v in params if k.startswith("key[") and k.endswith("]")]
        if MODE == "always422" and array_key:
            self._send(422, "Unprocessable Entity", reason="Unprocessable Entity")
            return
        if MODE == "vuln" and array_key:
            name = array_key[0][0][4:-1]
            m = INJ.match(name)
            if m and m.group(1) == m.group(2):
                # file found, signature check fails
                self._send(422, "Unknown or invalid file", reason="Unprocessable Entity")
                return
        self._send(404, "Unknown or invalid file", reason="Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
