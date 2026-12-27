#!/usr/bin/env python3
import os, re, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JOURNYX_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if MODE == "catchall":
            user = re.search(r"<username>(.*?)</username>", body, re.S)
            self._send(200, "incorrect or invalid password for user " + (user.group(1) if user else "") + "\n" + passwd)
            return
        if MODE == "other" or self.path != "/jtcgi/soap_cgi.pyc":
            self._send(404, "Not found")
            return
        value = ""
        entity = re.search(r'<!ENTITY\s+xxe\s+SYSTEM\s+"([^"]*)"', body)
        if entity and MODE == "vuln":
            url = entity.group(1)
            if url == "file:///etc/passwd":
                value = passwd
            elif url.startswith("http://"):
                try:
                    value = urllib.request.urlopen(url, timeout=5).read(200).decode("utf-8", "replace")
                except OSError:
                    value = ""
        found = re.search(r"<username>(.*?)</username>", body, re.S)
        user = found.group(1).replace("&xxe;", value) if found else ""
        fault = ('<?xml version="1.0" encoding="UTF-8"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">'
                 "<SOAP-ENV:Body><SOAP-ENV:Fault><faultcode>SOAP-ENV:Server</faultcode><faultstring>incorrect or invalid password for user "
                 + user + "</faultstring></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>")
        self._send(500, fault, "text/xml")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
