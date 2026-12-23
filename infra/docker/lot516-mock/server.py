#!/usr/bin/env python3
"""99AI, Apache Kylin, Tektronix 3 Series MDO, LearnPress and User Registration.

LOT516_PRODUCT: 99ai | kylin | tek | learnpress | userreg
LOT516_MODE:    vuln | patched
LOT516_VARIANT: "" | crash (99ai: export fails after the query) | catchall (same answer to every
                request) | other (another product)
LOT516_PREFIX:  sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT516_PRODUCT", "99ai")
VULN = os.environ.get("LOT516_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT516_VARIANT", "")
PREFIX = os.environ.get("LOT516_PREFIX", "")

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
WORDPRESS = {
    "learnpress": ("learnpress", "LearnPress – WordPress LMS Plugin", "4.4.9.1", "4.4.10"),
    "userreg": ("user-registration", "User Registration & Membership", "5.2.8", "5.3.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json;charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            return self._send(200, '{"code":401,"success":false,"message":"Internal server error"} KE-010003207')
        if VARIANT == "other" or not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = path[len(PREFIX):]
        post = self.command == "POST"

        if PRODUCT == "99ai":
            denied = '{"code":401,"success":false,"message":"login required"}'
            if path == "/api/chatLog/chatAll" and not post:
                return self._send(401, denied)
            if path == "/api/chatLog/exportExcel" and post:
                if not VULN:
                    return self._send(401, denied)
                if VARIANT == "crash":
                    return self._send(500, '{"code":500,"success":false,"message":"Internal server error"}')
                return self._send(201, "PK", XLSX, [("Content-Disposition", "attachment; filename=chat.xlsx")])
        elif PRODUCT == "kylin":
            if path == "/kylin/api/metastore/cleanup" and not post and VULN:
                return self._send(405, '{"status":405,"error":"Method Not Allowed",'
                                  '"path":"/kylin/api/metastore/cleanup"}', headers=[("Allow", "POST")])
            if path.startswith("/kylin/api/"):
                return self._send(401, '{"code":"999","msg":"KE-010003207: Can\'t authenticate."}')
        elif PRODUCT == "tek":
            if path == "/lxi/identification":
                fw = "1.19.13" if VULN else "1.21.1"
                return self._send(200, '<?xml version="1.0" encoding="UTF-8"?>\n'
                                  '<LXIDevice xmlns="http://www.lxistandard.org/InstrumentIdentification/1.0">\n'
                                  "<Manufacturer>TEKTRONIX</Manufacturer>\n<Model>MDO34</Model>\n"
                                  f"<FirmwareRevision>CF:91.1CT FV:{fw}</FirmwareRevision>\n</LXIDevice>\n",
                                  "text/xml")
        else:
            slug, title, old, new = WORDPRESS[PRODUCT]
            if path == f"/wp-content/plugins/{slug}/readme.txt":
                return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {old if VULN else new}\n",
                                  "text/plain; charset=utf-8")
        return self._send(404, "Not found", "text/plain")

    do_GET = do_POST = _handle


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
