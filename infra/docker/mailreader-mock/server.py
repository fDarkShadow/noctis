#!/usr/bin/env python3
"""Mailreader.com nph-mr.cgi mock (CVE-2002-1581 / CVE-2002-1582).

Reproduces `do=loginhelp` of the real nph-mr.cgi (misc.cgi loginHelp): the
html/loginhelp.html template with the `<!--begin-->` block replaced by
getTemplate("<configLanguage>.help"), i.e. the file
HTMLPath . configLanguage . ".help" read verbatim, and the english.cfg
TextCopyright footer "Mailreader.com <SoftwareVersion> Copyright (C) Kim Holviala".

  vuln     getTemplate() uses configLanguage as is (<= 2.3.31). With
           MAILREADER_NUL=1 (default, Perl < 5.20 truncates a path at NUL) a
           "../../etc/passwd%00" value reads /etc/passwd. MAILREADER_NUL=0 models
           the same code on a modern Perl, where open() refuses the NUL and the
           help block stays empty.
  patched  getTemplate() strips every character outside [A-Za-z0-9_.-] (the
           2.3.36 / Debian DSA-534 fix), so the traversal resolves to a file that
           does not exist and the help block stays empty.

MAILREADER_VERSION overrides the footer version, MAILREADER_DIR the CGI directory
(default /cgi-bin/mail). Any other path answers 404.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_to_bytes
from mocklib import serve

VULN_MODE = os.environ.get("MAILREADER_MODE", "patched") == "vuln"
NUL_TRUNCATES = os.environ.get("MAILREADER_NUL", "1") == "1"
VERSION = os.environ.get("MAILREADER_VERSION") or (
    "v2.3.31" if VULN_MODE else "v2.3.36 (2005-03-14)")
CGI = os.environ.get("MAILREADER_DIR", "/cgi-bin/mail").rstrip("/") + "/nph-mr.cgi"
HTML_PATH = "/usr/lib/mailreader/html/"

FILES = {
    HTML_PATH + "english.help": (
        "<TR><TD BGCOLOR=\"#000080\"><FONT COLOR=\"#FFFFFF\">\n"
        "\t<FONT SIZE=+1>Mailreader.com?</FONT>\n</FONT></TD></TR>\n"
        "<TR><TD><P>\n\tMailreader.com offers you an easy way to read your email anywhere.\n"
        "</TD></TR>\n"),
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"),
}

TEMPLATE = """<HTML>

<HEAD>

<TITLE>Mailreader.com - Help</TITLE>
</HEAD>

<BODY BGCOLOR="#FFFFFF" TEXT="#000000" LINK="#000080"
VLINK="#000080" ALINK="#FF0000">

<IMG SRC="/mailreader/gfx/tinylogo.gif" ALT="Mailreader.com" ALIGN=left WIDTH=100 HEIGHT=65>


<BR CLEAR=all><BR>

<TABLE WIDTH="100%">
<!--begin-->
</TABLE>

<TABLE WIDTH=100%>
\t<TD ALIGN=right>
\t\t<BR><HR SIZE=2><FONT SIZE=-1>Mailreader.com {version} Copyright (C) Kim Holviala 1997-2000.<BR>
\t</TD>
</TABLE>

</BODY>
</HTML>
"""


def get_template(name):
    """getTemplate(): HTMLPath . name, read verbatim ('' when it cannot be opened)."""
    if not VULN_MODE:
        name = re.sub(rb"[^A-Za-z0-9_.\-]", b"", name)
    if b"\0" in name:
        if not NUL_TRUNCATES:
            return ""          # modern Perl: open() fails on a NUL in the path
        name = name.split(b"\0", 1)[0]
    path = posixpath.normpath(HTML_PATH + name.decode("latin-1"))
    return FILES.get(path, "")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path != CGI:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        form = {}
        for pair in query.split("&"):
            k, _, v = pair.partition("=")
            form[unquote_to_bytes(k.replace("+", " "))] = unquote_to_bytes(v.replace("+", " "))
        if form.get(b"do", b"") != b"loginhelp":
            self._send(200, "<HTML><TITLE>Mailreader.com - Login</TITLE>"
                            "<BODY>Login</BODY></HTML>")
            return
        lang = form.get(b"configLanguage", b"english")
        # The footer comes from <Language>.cfg (TextCopyright): nph-mr.cgi loads
        # "$Language.cfg" too, so a traversal value leaves it empty.
        footer = ("Mailreader.com %s Copyright (C) Kim Holviala 1997-2000." % VERSION
                  if lang == b"english" else "")
        body = TEMPLATE.replace("Mailreader.com {version} Copyright (C) Kim Holviala 1997-2000.", footer)
        body = body.replace("<!--begin-->", get_template(lang + b".help"), 1)
        self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
