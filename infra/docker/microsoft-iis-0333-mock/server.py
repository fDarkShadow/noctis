#!/usr/bin/env python3
"""Microsoft IIS 5.0 mock — superfluous decoding / "double decode" (MS01-026,
CVE-2001-0333).

IIS 4.0/5.0 decoded a CGI request path once, checked the result for a ".."
path segment, then decoded it a SECOND time before mapping it to a file. A "\\" or
"." encoded twice (%255c, %%35c, %%35%63, %25%35%63, %252e) reads "%5c" /
"%2e" at check time and "\\" / "." afterwards, so a path under a virtual
directory with execute permission (/scripts/ by default) climbs out of the
web root and reaches %WINDIR%\\system32\\cmd.exe, which IIS runs as a CGI:
the query string (no "=") becomes its command line, split on "+" and
URL-decoded. cmd.exe prints no HTTP headers, so IIS 5 wraps its output in a
"502 CGI Error" page, verbatim (not HTML-encoded).

IIS_MODE:
  vuln     the double-decoded traversal reaches cmd.exe; "dir" and
           "set /a A*B" are run
  dironly  same, but the arithmetic command prints nothing (covers the
           directory-listing-only branch)
  patched  MS01-026 installed: the path is decoded once, "%5c" is not a
           separator, the program is not found (404)
  blanket  honeypot: any request under /winnt/ returns a canned "dir" listing
           (must not be reported: the missing-program control catches it)
  reflect  404 page echoing the requested URL (must not be reported)

IIS_LANG=fr: French Windows — "dir" prints "Répertoire de c:\\" instead of
"Directory of c:\\" (only the "<DIR>" entries are language-independent).

IIS_VULN_DIR (default "/scripts/"): the virtual directory with execute
permission (other directories get a 404). IIS_UNI (default: any): when set,
only paths carrying this encoding are let through (e.g. "%252e", to prove
the "/." layout on its own).
"""
import os
import posixpath
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IIS_MODE", "patched")
VULN_DIR = os.environ.get("IIS_VULN_DIR", "/scripts/")
UNI = os.environ.get("IIS_UNI", "")
LANG = os.environ.get("IIS_LANG", "en")

DIR_LISTING = (
    " Volume in drive C has no label.\r\n"
    " Volume Serial Number is 1C2D-3E4F\r\n"
    "\r\n"
    " Directory of c:\\\r\n"
    "\r\n"
    "10/12/2000  09:15p      <DIR>          Documents and Settings\r\n"
    "10/12/2000  09:21p      <DIR>          Inetpub\r\n"
    "10/12/2000  09:18p      <DIR>          Program Files\r\n"
    "11/03/2000  02:40p      <DIR>          WINNT\r\n"
    "10/12/2000  09:12p                   0 AUTOEXEC.BAT\r\n"
    "10/12/2000  09:12p                   0 CONFIG.SYS\r\n"
    "               2 File(s)              0 bytes\r\n"
    "               4 Dir(s)   3,524,059,136 bytes free\r\n"
)

CGI_ERROR = (
    "<head><title>Error in CGI Application</title></head>\n"
    "<body><h1>CGI Error</h1>The specified CGI application misbehaved by not "
    "returning a complete set of HTTP headers.  The headers it did return are:"
    "<p><p><pre>%s</pre>\n"
)


def run_cmd(args):
    """cmd.exe /c <args> — only the two read-only commands the scanner sends."""
    if len(args) < 2 or args[0].lower() != "/c":
        return ""
    if args[1].lower() == "dir":
        if LANG == "fr":
            return (DIR_LISTING.replace("Volume in drive C has no label.", "Le volume dans le lecteur C n'a pas de nom.")
                    .replace("Volume Serial Number is", "Le num\u00e9ro de s\u00e9rie du volume est")
                    .replace("Directory of", "R\u00e9pertoire de"))
        return DIR_LISTING
    if len(args) >= 4 and args[1].lower() == "set" and args[2].lower() == "/a":
        if MODE == "dironly":
            return ""
        m = re.fullmatch(r"(\d{1,9})\*(\d{1,9})", args[3])
        if m:
            return str((int(m.group(1)) * int(m.group(2))) & 0x7FFFFFFF)
    return ""


def resolve_cgi(raw):
    """IIS 5.0 pre-MS01-026 path handling: decode, check, decode again.

    Returns the program name (e.g. "cmd.exe") when the path reaches
    /winnt/system32/<program> from the executable virtual directory, else None.
    """
    if UNI and UNI.lower() not in raw.lower():
        return None
    vdir = re.match(r"/(?:[A-Za-z0-9_-]+/)?", raw).group(0)
    if vdir.lower() != VULN_DIR.lower():
        return None
    first = unquote(raw)
    # The security check, on the once-decoded path: no ".." segment ("/" and
    # "\\" both separate). "..%5c.." is one odd-looking name to it.
    if ".." in re.split(r"[/\\]", first):
        return None
    second = unquote(first).replace("\\", "/")  # the superfluous decode
    if "/../" not in second + "/":
        return None
    m = re.fullmatch(r"/winnt/system32/([^/]+)", posixpath.normpath(second), re.I)
    return m.group(1) if m else None


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Microsoft-IIS/5.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self, echo=False):
        extra = ("<p>Requested URL: %s</p>" % escape(self.path)) if echo else ""
        self._send(404, "<html><head><title>The page cannot be found</title></head>"
                        "<body><h2>HTTP 404 - File not found</h2>%s"
                        "Internet Information Services</body></html>" % extra)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, "<html><head><title>Under Construction</title></head>"
                                   "<body>Welcome to IIS 5.0</body></html>")
        if MODE == "blanket" and "/winnt/" in self.path.lower():
            return self._send(502, CGI_ERROR % DIR_LISTING)
        if MODE == "reflect":
            return self._not_found(echo=True)

        raw, _, query = self.path.partition("?")
        if MODE in ("vuln", "dironly") and (resolve_cgi(raw) or "").lower() == "cmd.exe":
            args = [unquote(a) for a in query.split("+") if a]
            return self._send(502, CGI_ERROR % run_cmd(args))
        return self._not_found()

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
