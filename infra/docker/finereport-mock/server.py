#!/usr/bin/env python3
"""FineReport mock: ReportServer design_save_svg (CVE-2021-48014) and get_geo_json (CVE-2019-25785)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: writes and runs the JSP. patched: refuses the operation. static: writes it but serves the source.
MODE = os.environ.get("FINEREPORT_MODE", "patched")
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        query = parse_qs(urlsplit(self.path).query)
        if query.get("cmd") == ["get_geo_json"] and path == os.environ.get("FINEREPORT_APP", "/WebReport") + "/ReportServer":
            # CVE-2019-25785. FINEREPORT_GEO=catchall answers the privilege file for any name.
            name = query.get("resourcepath", [""])[0]
            if os.environ.get("FINEREPORT_GEO") == "catchall" or (MODE == "vuln" and name == "privilege.xml"):
                return self._send(200, '<PrivilegeManager releaseVersion="8.0.0">\n<rootManagerName>\n<![CDATA[mock]]></rootManagerName>\n'
                                  "<rootManagerPassword>\n<![CDATA[___0000]]></rootManagerPassword>\n</PrivilegeManager>")
            return self._send(200, "")
        if path == "/WebReport/ReportServer":
            return self._send(200, "FineReport ReportServer")
        jsp = FILES.get(path)
        if jsp is None:
            return self._send(404, "Not Found")
        m = re.search(r'out\.print\("NOCTIS"\+\((\d+)\*(\d+)\)\+"END"\)', jsp)
        if MODE == "vuln" and m:
            if "delete()" in jsp:
                del FILES[path]
            return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
        self._send(200, jsp)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/WebReport/ReportServer" or query.get("cmd") != ["design_save_svg"] or MODE == "patched":
            return self._send(403, "Forbidden")
        name = query["filePath"][0].rsplit("/", 1)[1]
        # A name without ".svg" only creates folders, no file.
        if ".svg" in name:
            FILES["/WebReport/" + name] = json.loads(raw)["__CONTENT__"]
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
