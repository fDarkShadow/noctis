#!/usr/bin/env python3
"""Mock for the lot 704 SQL injection tests (CVE-2018-25398, -25402, -25404, -25407, -25420).

LOT704_APP=<CVE> picks the product; "<CVE>:nomarker" drops the product name, "<CVE>:echo" repeats the request
parameters without running them, "<CVE>:slow" (timing test) delays the injectable request whatever its condition. LOT704_MODE=vuln runs the
injected SQL the way the real product does; patched treats it as data.
"""
import hashlib
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("LOT704_MODE", "patched") == "vuln"
APP, _, VARIANT = os.environ.get("LOT704_APP", "CVE-2018-25398").partition(":")
ISES = ("CVE-2018-25398", "CVE-2018-25402", "CVE-2018-25404")
MD5 = re.compile(r"MD5\('(\w+)'\)")


def digest(value):
    return hashlib.md5(value.encode()).hexdigest()


def sql_error(value):
    """XPath error of MariaDB: the quoted string is cut to 32 characters."""
    return "XPATH syntax error: '~%s...'" % digest(MD5.search(value).group(1))[:28]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ises(self, path, params):
        title = "Some other portal" if VARIANT == "nomarker" else "Tickets - free open source computer-aided dispatch software (CAD)"
        login = "<HTML><HEAD><TITLE>%s</TITLE></HEAD><FORM><INPUT NAME=\"frm_user\"><INPUT NAME=\"frm_passwd\"></FORM></HTML>" % title
        if VARIANT == "echo" and params:
            return self._send(200, "<FORM NAME='frm_facnote'>%s</FORM> XPATH syntax error: '~none'" % html.escape(" ".join(params.values())))
        if path == "main.php":
            injected = params.get("frm_passwd", "")
            if VULN and APP == "CVE-2018-25398" and "EXTRACTVALUE" in injected and injected.startswith("')"):
                return self._send(200, "<FONT CLASS=\"warn\">Additional info: '<B>%s</B>'</FONT>" % sql_error(injected))
            return self._send(200, login)
        if path == "add_facnote.php" and "ticket_id" in params:
            value = params["ticket_id"]
            origin = ""
            if VULN and APP == "CVE-2018-25404" and re.match(r"^-1 UNION SELECT 1,2,MD5\('\w+'\),4,0,6,7,8,9,10,11$", value):
                origin = digest(MD5.search(value).group(1))
            return self._send(200, "<FORM NAME='frm_facnote'><INPUT NAME=\"frm_origin\" TYPE=\"text\" VALUE=\"%s\" />"
                              "<INPUT TYPE = 'hidden' NAME = 'frm_ticket_id' VALUE='%s' /></FORM>" % (origin, value))
        if path == "inc_types_graph.php":
            value = params.get("p1", "")
            if VULN and APP == "CVE-2018-25402" and value.startswith("1'") and "EXTRACTVALUE" in value:
                return self._send(200, "<FONT CLASS=\"warn\">Additional info: '<B>%s</B>'</FONT>" % sql_error(value))
            return self._send(200, "")
        return self._send(404, "Not found")

    def _aiopmsd(self, path, params):
        if path in ("", "index.php"):
            name = "Another movie site" if VARIANT == "nomarker" else '<meta name="generator" content="AiOPMSD Script by animecity.xyz beta v1.0.0" />'
            return self._send(200, "<html><head>%s</head></html>" % name)
        if path == "watch.php":
            value = params.get("id", "")
            if VARIANT == "echo":
                return self._send(200, html.escape(value, quote=False) + " XPATH syntax error: '~none'")
            if VULN and value.startswith("0'") and "EXTRACTVALUE" in value:
                return self._send(200, "Koneksi atau query bermasalah: SQLSTATE[HY000]: General error: 1105 %s<br/>" % sql_error(value))
            return self._send(200, "<html></html>")
        return self._send(404, "Not found")

    def _endonesia(self, path, params):
        if path in ("", "index.php"):
            title = "Some other site" if VARIANT == "nomarker" else "Welcome to eNdonesia"
            return self._send(200, "<html><title>%s</title></html>" % title)
        if path == "mod.php" and params.get("mod") == "diskusi" and "did" in params:
            if VARIANT == "slow":
                time.sleep(4)
            elif VULN and re.search(r"'\|\|\(SELECT 'a' FROM \(SELECT SLEEP\(IF\(9=9,4,0\)\)\)a\)\|\|'$", params["did"]):
                time.sleep(4)
            return self._send(200, "<html>topic</html>")
        if path == "mod.php":
            return self._send(200, "<html>page</html>")
        return self._send(404, "Not found")

    def _handle(self, params):
        path = urlparse(self.path).path.lstrip("/")
        if APP in ISES:
            return self._ises(path, params)
        if APP == "CVE-2018-25420":
            return self._aiopmsd(path, params)
        return self._endonesia(path, params)

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        self._handle({k: v[0] for k, v in q.items()})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        self._handle({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
