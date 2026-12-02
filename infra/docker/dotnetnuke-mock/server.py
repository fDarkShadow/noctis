#!/usr/bin/env python3
# Mock for DotNetNuke (DNN) — CVE-2017-9822
# XmlSerializer deserialization of the DNNPersonalization cookie, triggered when
# DNN renders its 404 page for an anonymous visitor.
#
# Modes (DNN_MODE env):
#   vuln    — DNN 9.1.0: the plaintext cookie's <profile><item type="..."> is
#             parsed and, when the type is
#             ExpandedWrapper`2[[FileSystemUtils],[ObjectDataProvider]], the
#             ObjectDataProvider's MethodName/MethodParameters are "invoked".
#             Only FileSystemUtils.WriteFile is simulated: C:\Windows\win.ini
#             yields canned default content, any other path yields
#             "Error : Could not find file '<path>'." — both streamed ahead of
#             the 404 page, as the real WriteFile and its catch block do.
#   patched — DNN 9.1.1+: the cookie must decrypt with the site key; a
#             plaintext cookie is discarded and the plain 404 page is returned.
#   echo    — a site that reflects the raw cookie in an "Error : " line of its
#             404 page without deserializing it. Must stay clean.
#   decoy   — a site whose 404 page always shows win.ini-like section headers,
#             cookie or not (honeypot / page publishing win.ini). The feed's
#             cookie-less baseline must keep this clean.
#
# DNN_NO_WININI=1: vuln host without C:\Windows\win.ini (other system drive /
# directory) — WriteFile errors on it too, only the random-file proof fires.
#
# DNN_NOTFOUND_STATUS env (default 404): status of the 404 page. 200 mimics a DNN
# site with a custom "page not found" tab — still vulnerable.
#
# No subprocess / exec / eval / file I/O: win.ini is a canned string.
import os
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DNN_MODE", "patched")
NO_WININI = os.environ.get("DNN_NO_WININI", "") == "1"
NOTFOUND_STATUS = int(os.environ.get("DNN_NOTFOUND_STATUS", "404"))

WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)

NOT_FOUND_PAGE = (
    "<!DOCTYPE html>\n<html><head><title>404 Error Page</title>\n"
    "<meta name=\"generator\" content=\"DotNetNuke \" />\n"
    "<!--**********************************************************************************-->\n"
    "<!-- DNN Platform - http://www.dnnsoftware.com                                        -->\n"
    "<!--**********************************************************************************-->\n"
    "</head><body><div id=\"dnn_ContentPane\"><h2>Page Not Found</h2>"
    "<p>The page you requested could not be found.</p></div></body></html>\n"
)

DECOY_PAGE = (
    "<!DOCTYPE html>\n<html><head><title>404</title></head><body><pre>\n"
    + WIN_INI.replace("\r\n", "\n")
    + "</pre></body></html>\n"
)

XSI = "{http://www.w3.org/2001/XMLSchema-instance}type"


def personalization_cookie(header):
    marker = "DNNPersonalization="
    idx = header.find(marker)
    if idx < 0:
        return None
    return header[idx + len(marker):].split(";", 1)[0]


def deserialize(profile_xml):
    """Simulate DNN 9.1.0's Personalization.DeserializeHashTableXml for the
    FileSystemUtils/ObjectDataProvider gadget. Returns the bytes WriteFile
    would stream into the response ("" otherwise)."""
    try:
        root = ET.fromstring(profile_xml)
    except ET.ParseError:
        return ""
    out = []
    for item in root.iter("item"):
        type_name = item.get("type", "")
        if not ("ExpandedWrapper`2" in type_name
                and "DotNetNuke.Common.Utilities.FileSystemUtils" in type_name
                and "System.Windows.Data.ObjectDataProvider" in type_name):
            continue
        prop = item.find("./*/ProjectedProperty0")
        if prop is None:
            continue
        method = (prop.findtext("MethodName") or "").strip()
        inst = prop.find("ObjectInstance")
        if inst is None or inst.get(XSI) != "FileSystemUtils":
            continue
        params = [a.text or "" for a in prop.findall("./MethodParameters/anyType")]
        if method != "WriteFile" or len(params) != 1:
            continue
        path = params[0].strip()
        if path.lower() == r"c:\windows\win.ini" and not NO_WININI:
            out.append(WIN_INI)
        else:
            out.append("Error : Could not find file '%s'." % path)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "decoy":
            self._send(NOTFOUND_STATUS, DECOY_PAGE)
            return
        if self.path in ("/", "/Default.aspx"):
            self._send(200, NOT_FOUND_PAGE.replace("404 Error Page", "Home"))
            return
        prefix = ""
        if MODE == "echo":
            prefix = "Error : invalid profile cookie: %s\n" % self.headers.get("Cookie", "")
        if MODE == "vuln":
            cookie = personalization_cookie(self.headers.get("Cookie", ""))
            if cookie:
                prefix = deserialize(cookie)
        self._send(NOTFOUND_STATUS, prefix + NOT_FOUND_PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
