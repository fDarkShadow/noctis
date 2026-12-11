#!/usr/bin/env python3
# Mock for VMTurbo Operations Manager 4.5.x /help/doIt.cgi — CVE-2014-3806
# (directory traversal through the xml_path parameter, NUL-terminated).
#
# Env VMTURBO_3806_MODE:
#   vuln     /help/index.html names the product; doIt.cgi?FUNC=load_xml_file&xml_path=
#            reads the file named by xml_path (traversal, trailing %00 accepted).
#            A path whose directory part does not exist returns an empty 200.
#   blanket  tarpit: every load_xml_file request returns a passwd file.
#   patched  (default) the page is still served; xml_path is confined to the help
#            directory, any traversal returns an error page.
# VMTURBO_3806_BASE (default "") serves everything below that prefix, e.g. /VMTurbo.
# No file is read from disk: the "filesystem" is two in-memory entries.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("VMTURBO_3806_MODE", "patched")
BASE = os.environ.get("VMTURBO_3806_BASE", "")
FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "windows/win.ini": "[fonts]\n[extensions]\n",
}
PAGE = "<html><head><title>Help</title></head><body><h1>VMTurbo Operations Manager</h1><div>>VMTurbo Operations Manager Help</div></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # route on the raw request line: http.server keeps the query verbatim
        raw = self.path
        if not raw.startswith(BASE + "/"):
            self._send(404, "Not found")
            return
        path, _, query = raw[len(BASE):].partition("?")
        if path == "/help/index.html":
            self._send(200, PAGE)
            return
        if path == "/help/doIt.cgi" and "FUNC=load_xml_file" in query:
            m = re.search(r"xml_path=([^&]*)", query)
            xp = unquote(m.group(1)) if m else ""
            xp = xp.split("\x00")[0]
            if MODE == "blanket":
                self._send(200, FILES["etc/passwd"])
                return
            if MODE == "vuln":
                # the traversal prefix resolves to the filesystem root
                target = re.sub(r"^(\.\./)+", "", xp)
                if "../" not in target and target in FILES:
                    self._send(200, FILES[target])
                else:
                    self._send(200, "")
                return
            self._send(403, "Invalid xml_path")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
