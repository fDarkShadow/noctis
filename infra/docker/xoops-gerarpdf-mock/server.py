#!/usr/bin/env python3
# XOOPS site with a module exporting PDF files. Modes: vuln, patched (cid cast to an integer),
# other (not XOOPS), slow (the export is always slow). XOOPS_QUOTED=1 puts cid inside quotes in the query.
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit
from mocklib import serve

MODE = os.environ.get("XOOPS_MODE", "patched")
QUOTED = os.environ.get("XOOPS_QUOTED") == "1"
SCRIPT = "/modules/patient/gerar_pdf.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            generator = "OtherCMS" if MODE == "other" else "XOOPS"
            return self._send(200, '<html><head><meta name="generator" content="%s"></head>'
                                   '<body><a href="%s?cid=3">PDF</a></body></html>' % (generator, SCRIPT))
        if url.path == SCRIPT:
            cid = parse_qs(url.query).get("cid", [""])[0]
            if MODE == "slow":
                time.sleep(6.5)
            elif MODE in ("vuln", "other") and "SLEEP(" in cid and ("'" in cid) == QUOTED:
                time.sleep(int(cid.split("SLEEP(")[1].split(")")[0]))
            return self._send(200, "%PDF-1.4 patient record")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
