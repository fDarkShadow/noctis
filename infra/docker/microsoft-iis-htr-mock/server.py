#!/usr/bin/env python3
"""Microsoft IIS 5.0 mock — ISM.DLL ".htr" source fragment disclosure
(CVE-2000-0457 / MS00-031 and CVE-2000-0630 / MS00-044).

IIS maps the .htr extension to ISM.DLL. Asking for an existing file with a
".htr" tail makes ISM.DLL strip the tail and send back the file itself, minus
anything between "<%" and "%>". global.asa keeps its code in
<SCRIPT RUNAT=Server> blocks, so its whole source comes back, while a direct
GET /global.asa is refused (HTTP 500.15).

  CVE-2000-0457  /global.asa%20%20…(~230 × %20).htr   (fixed by MS00-031)
  CVE-2000-0630  /global.asa+.htr                     (fixed by MS00-044)

IIS_MODE:
  vuln     both tails disclose the file
  plus     MS00-031 installed, MS00-044 missing: only "+.htr" discloses
  patched  every ".htr" request on an existing file is refused (404)
  blanket  honeypot: any ".htr" request returns a fake global.asa
  raw      misconfigured server: global.asa served as plain text on any path
           (no ISM.DLL behaviour — must not be reported as this flaw)

IIS_APP_DIR (default "/"): directory of the default application. When it is
not "/", GET / answers 302 with an absolute Location to <dir>default.asp, as
IIS does for a site whose home page redirects into an application.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IIS_MODE", "patched")
APP_DIR = os.environ.get("IIS_APP_DIR", "/")
if not APP_DIR.endswith("/"):
    APP_DIR += "/"

GLOBAL_ASA = (
    "<!-- global.asa — Noctis Intranet -->\r\n"
    "<OBJECT RUNAT=Server SCOPE=Session ID=MyInfo PROGID=\"MSWC.MyInfo\"></OBJECT>\r\n"
    "<SCRIPT LANGUAGE=VBScript RUNAT=Server>\r\n"
    "Sub Application_OnStart\r\n"
    "    Application(\"DB_ConnectString\") = \"DSN=Intranet;UID=webapp;PWD=S3cr3tDbPw!\"\r\n"
    "End Sub\r\n"
    "Sub Session_OnStart\r\n"
    "    Session.Timeout = 20\r\n"
    "End Sub\r\n"
    "</SCRIPT>\r\n"
)

DEFAULT_ASP = (
    "<%@ LANGUAGE=\"VBScript\" %>\r\n"
    "<html><head><title>Intranet</title></head><body>\r\n"
    "<% Response.Write Application(\"DB_ConnectString\") %>\r\n"
    "</body></html>\r\n"
)

FILES = {
    APP_DIR + "global.asa": GLOBAL_ASA,
    APP_DIR + "default.asp": DEFAULT_ASP,
}

FAKE_ASA = "<SCRIPT LANGUAGE=VBScript RUNAT=Server>\r\nSub Application_OnStart\r\nEnd Sub\r\n</SCRIPT>\r\n"

SPACES_HTR = re.compile(r"^(?P<file>.+?)(?:%20){100,}\.htr$", re.I)
PLUS_HTR = re.compile(r"^(?P<file>.+?)\+\.htr$", re.I)


def ism_render(text):
    """ISM.DLL treats <% … %> as its own directives: output stops at the first one."""
    cut = text.find("<%")
    return text if cut < 0 else text[:cut]


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Microsoft-IIS/5.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        self._send(404, "<html><head><title>The page cannot be found</title></head>"
                        "<body><h2>HTTP 404 - File not found</h2>Internet Information Services</body></html>")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        host = self.headers.get("Host", "localhost")

        if MODE == "raw":
            if path.lower().endswith((".asa", ".htr")):
                return self._send(200, GLOBAL_ASA, "text/plain")
            return self._not_found()

        if path == "/" and APP_DIR != "/":
            scheme = "https" if self.server.server_port == 443 else "http"
            loc = "%s://%s%sdefault.asp" % (scheme, host, APP_DIR)
            return self._send(302, "<head><title>Object moved</title></head><body>"
                                   "<h1>Object Moved</h1>This object may be found "
                                   "<a HREF=\"%s\">here</a>.</body>" % loc,
                              extra={"Location": loc})
        if path == "/":
            return self._send(200, "<html><head><title>Under Construction</title></head>"
                                   "<body>Welcome to IIS 5.0</body></html>")

        if path.lower().endswith(".htr"):
            if MODE == "blanket":
                return self._send(200, FAKE_ASA)
            m_sp = SPACES_HTR.match(path)
            m_pl = PLUS_HTR.match(path)
            target = None
            if m_sp and MODE == "vuln":
                target = m_sp.group("file")
            elif m_pl and MODE in ("vuln", "plus"):
                target = m_pl.group("file")
            if target is not None and target in FILES:
                return self._send(200, ism_render(FILES[target]))
            return self._not_found()

        if path.lower().endswith("global.asa"):
            return self._send(500, "<html><head><title>The page cannot be displayed</title></head>"
                                   "<body><h2>HTTP 500.15 - Server error: Direct requests for "
                                   "GLOBAL.ASA are not allowed.</h2>Internet Information Services"
                                   "</body></html>")
        if path in FILES:
            return self._send(200, "<html><head><title>Intranet</title></head><body>"
                                   "DSN=Intranet</body></html>")
        return self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
