#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# phpFileManager. vuln = 1.8.0 with no password, vuln_noexec = same but uploads are not executed,
# patched = 1.8.1 (login page until a password is set). PHPFM_PATH moves the script (default /),
# PHPFM_SENT translates the success message.
# As in 1.8.0, the digits 0 and 1 are mangled in uploaded file names.

MODE = os.environ.get("PHPFM_MODE", "patched")
BASE = os.environ.get("PHPFM_PATH", "/")
FILES = {}
SENT = os.environ.get("PHPFM_SENT", "File sent")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == BASE:
            if MODE == "patched":
                return self._send(200, "<html><head><title>PHP File Manager</title></head><body>"
                                       "<form><input type=password name=fm_pass_login></form></body></html>")
            if q.get("frame") == ["3"] and "action" not in q:
                return self._send(200, "<html><head><title>PHP File Manager</title></head><body>"
                                       "<form name=\"form_action\"><input type=hidden name=\"fm_current_dir\" "
                                       "value=\"/var/www/html/\"><input type=hidden name=\"selected_file_list\" value=\"\"></form></body></html>")
            if q.get("action") == ["4"]:
                FILES.pop(q.get("selected_file_list", [""])[0], None)
                return self._send(200, "<html></html>")
            return self._send(200, "<html><head><title>PHP File Manager</title></head><body>"
                                   "<form name=\"upload_form\"><input type=hidden name=dir_dest value=\"/var/www/html" + BASE.rsplit("/", 1)[0] + "/\">"
                                   "</form></body></html>")
        folder, name = url.path.rsplit("/", 1)
        if folder == BASE.rsplit("/", 1)[0] and name in FILES:
            code = FILES[name]
            if MODE == "vuln_noexec":
                return self._send(200, code, "text/plain")
            m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)", code)
            del FILES[name]
            return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))) if m else "")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        m = re.search(r'name="upfiles\[\]"; filename="([^"/\\]+)"\r\nContent-Type: [^\r]*\r\n\r\n(.*?)\r\n------', raw, re.S)
        if MODE == "patched" or urlsplit(self.path).path != BASE or not m or 'name="action"' not in raw:
            return self._send(200, "<html><head><title>PHP File Manager</title></head></html>")
        name = m.group(1).replace("0", "Y").replace("1", "u")
        FILES[name] = m.group(2)
        self._send(200, "<html><head><title>PHP File Manager</title></head><body><font color=green>%s</font>:</td>"
                        "<td>%s</td> Upload Finished</body></html>" % (SENT, name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
