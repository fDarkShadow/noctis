#!/usr/bin/env python3
"""Mock of FTP-Flask-python (CVE-2025-57633). No shell is run: the injected sleep is emulated.

FTPFLASK_MODE  "vuln" waits the injected sleep, "patched" treats the file name as a plain argument,
               "slow" takes 9 s on every upload, "other" serves an unrelated page
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("FTPFLASK_MODE", "patched")
FORM = """<!DOCTYPE html>
<body>
<p name="status">FTP start button is used to create ftp server with folder /var/ftp <br>
<b>File URL : ftp://ip_address /pub/cfg_files/filename</b></p>
<form method="POST">
<input type="submit" name="submit" value="FTP Start"><br>
<input type="submit" name="submit" value="FTP Stop"><br>
File Name : <input type="text" id="ftp_file" name="ftp_file" >
<input type="submit" name="submit" value="Upload File">
</form></body></html>"""
DONE = "<script> alert('File Uploaded on FTP server'); window.location = 'ftp.html';</script>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/ftp.html" and MODE != "other":
            self._send(200, FORM)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != "/ftp.html" or MODE == "other" or form.get("submit") != ["Upload File"]:
            self._send(400, "Bad Request")
            return
        if MODE == "slow":
            time.sleep(9)
        elif MODE == "vuln":
            m = re.match(r";sleep (\d+);#$", form.get("ftp_file", [""])[0])
            if m:
                time.sleep(min(int(m.group(1)), 10))
        self._send(200, DONE)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
