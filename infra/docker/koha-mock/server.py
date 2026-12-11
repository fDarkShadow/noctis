#!/usr/bin/env python3
"""Koha ILS staff interface mock — tools/pdfViewer.pl absolute path traversal
(CVE-2014-1922, Koha bug 11660).

Koha before 3.8.23 / 3.10.13 / 3.12.10 / 3.14.3 ships tools/pdfViewer.pl, which
opens the file named by `tmpFileName` (2-argument Perl open "<$tmpFileName")
without any check and without authentication. The fixed releases delete the
script. The reply reproduces what the real script prints under Apache mod_cgi
(checked against a reconstruction on Apache 2.4 + CGI.pm): its first print is
a lone Content-Disposition header block, so CGI.pm's own Content-Type header
and the XHTML start_html() wrapper land in the BODY, followed by the file
content right after "<body>\\n". Canned files only — the host is never read.

Modes (KOHA_MODE):
  vuln     tmpFileName opens any canned file (absolute path, ../ resolved).
  patched  Koha >= 3.14.3: pdfViewer.pl is gone, Apache answers 404.
  blanket  honeypot: returns the fake passwd for ANY tmpFileName containing
           "passwd", even an absent file (control FP trap).

CVE-2011-4715 (Koha 3.4 < 3.4.7 / 3.6 < 3.6.1, OPAC): /cgi-bin/koha/opac-main.pl
builds a template path from the KohaOpacLanguage cookie, so "../" in the cookie
includes any file. In vuln and blanket mode the OPAC page carries the canned
file named by the cookie (traversal prefix and trailing %00 stripped); patched
serves the plain OPAC page.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("KOHA_MODE", "patched")

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "koha:x:1000:1000:Koha,,,:/home/koha:/bin/bash\n"
)
FAKE_FILES = {"/etc/passwd": FAKE_PASSWD}

PDF_HEAD = (
    "Content-Type: application/pdf; charset=ISO-8859-1\r\n\r\n"
    "<!DOCTYPE html\n"
    "\tPUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\"\n"
    "\t \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n"
    "<html xmlns=\"http://www.w3.org/1999/xhtml\" lang=\"en-US\" xml:lang=\"en-US\">\n"
    "<head>\n"
    "<title>Codify to PDF</title>\n"
    "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\" />\n"
    "</head>\n"
    "<body>\n"
)
PDF_TAIL = "\n</body>\n</html>"

MAINPAGE = """<!DOCTYPE html>
<html lang="en"><head><title>Koha &rsaquo; Log in to Koha</title></head>
<body id="main_auth" class="main_main-auth"><div id="login"><h1><a href="http://koha-community.org">Koha</a></h1>
<form action="/cgi-bin/koha/mainpage.pl" method="post" name="loginform" id="loginform">
<input type="text" name="userid" id="userid" /><input type="password" name="password" id="password" />
</form></div></body></html>
"""
NOT_FOUND = ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n"
             "<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n"
             "<p>The requested URL was not found on this server.</p>\n</body></html>\n")


OPAC_HEAD = ("<!DOCTYPE html>\n<html lang=\"en\"><head><title>Koha online catalog</title></head>\n"
             "<body id=\"opac-main\">\n<div id=\"opac-main\"><h1>Welcome to the Koha catalogue</h1></div>\n")
OPAC_TAIL = "</body></html>\n"


def opac_main(cookie):
    lang = ""
    for part in cookie.split(";"):
        k, _, v = part.strip().partition("=")
        if k == "KohaOpacLanguage":
            lang = v
    if MODE == "blanket":
        inc = FAKE_PASSWD if "passwd" in lang else ""
    elif MODE == "vuln" and lang.endswith("%00"):
        inc = FAKE_FILES.get(posixpath.normpath("/" + lang[:-3]), "")
    else:
        inc = ""
    return OPAC_HEAD + inc + OPAC_TAIL


def pdf_viewer(name):
    if MODE == "blanket":
        return PDF_HEAD + (FAKE_PASSWD if "passwd" in name else "") + PDF_TAIL
    path = posixpath.normpath(name) if name.startswith("/") else None
    return PDF_HEAD + FAKE_FILES.get(path, "") + PDF_TAIL


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Apache/2.2.22 (Debian)")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/", "/cgi-bin/koha/mainpage.pl"):
            self._send(200, MAINPAGE)
            return
        if parts.path == "/cgi-bin/koha/opac-main.pl":
            self._send(200, opac_main(self.headers.get("Cookie", "")))
            return
        if parts.path == "/cgi-bin/koha/tools/pdfViewer.pl" and MODE in ("vuln", "blanket"):
            q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            self._send(200, pdf_viewer(q.get("tmpFileName", "")), ct="text/x-perl",
                       extra=[("Content-Disposition", "attachment; filename = barcodes.pdf")])
            return
        self._send(404, NOT_FOUND, ct="text/html; charset=iso-8859-1")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
