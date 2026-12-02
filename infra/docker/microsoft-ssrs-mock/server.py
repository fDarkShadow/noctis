#!/usr/bin/env python3
"""Microsoft SQL Server Reporting Services mock — CVE-2020-0618.

GET  /ReportServer/                       native-mode folder page with the
                                          "Reporting Services Version <build>"
                                          footer (vuln 13.0.5026.0 = 2016 SP2 RTM,
                                          patched 13.0.5622.0 = 2016 SP2 CU11).
POST /ReportServer/Pages/ReportViewer.aspx
     NavigationCorrector$PageState=NeedsCorrection
     NavigationCorrector$ViewState=<LosFormatter blob>
                                          vuln: strictly parses the blob (LosFormatter
                                          header + 7-bit length, MS-NRBF header,
                                          TypeConfuseDelegate SortedSet/ComparisonComparer
                                          -> Process.Start(String, String) structure,
                                          ArraySingleString ["/c <cmd>", "cmd"]) and
                                          "executes" it: the only effect emulated is
                                          the HTTP GET to the URL found in <cmd>.
                                          patched: never deserializes, no callback.

SSRS_AUTH=basic makes every request require HTTP Basic (any user / password
"noctis-ssrs"), like an <RSWindowsBasic/> Report Server; 401 otherwise.
"""
import base64
import os
import re
import struct
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("SSRS_MODE", "patched") == "vuln"
BASIC_AUTH = os.environ.get("SSRS_AUTH", "anonymous") == "basic"
BASIC_PASSWORD = "noctis-ssrs"
VERSION = "13.0.5026.0" if VULN_MODE else "13.0.5622.0"

PROCESS_START = b"System.Diagnostics.Process Start(System.String, System.String)"
_URL_RE = re.compile(r"https?://[0-9A-Za-z._:\[\]-]+/[0-9A-Za-z-]+")


def _read_7bit(buf, pos):
    value, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return value, pos


def _read_lps(buf, pos):
    n, pos = _read_7bit(buf, pos)
    return buf[pos:pos + n], pos + n


def parse_viewstate(b64):
    """Return the `/c ...` argument of a well-formed TypeConfuseDelegate
    LosFormatter blob, or None. Raises nothing — malformed input is None."""
    try:
        raw = base64.b64decode(b64, validate=True)
        if raw[:3] != b"\xff\x01\x32":           # ObjectStateFormatter, Token_BinarySerialized
            return None
        length, pos = _read_7bit(raw, 3)
        nrbf = raw[pos:]
        if len(nrbf) != length:
            return None
        if nrbf[:17] != b"\x00" + struct.pack("<iiii", 1, -1, 1, 0):  # SerializationHeaderRecord
            return None
        for needle in (b"System.Collections.Generic.SortedSet`1", b"ComparisonComparer`1",
                       b"System.DelegateSerializationHolder", PROCESS_START, b"\x0b"):
            if needle not in nrbf:
                return None
        # ArraySingleString objId 4, length 2, first member BinaryObjectString objId 6
        marker = b"\x11" + struct.pack("<ii", 4, 2) + b"\x06" + struct.pack("<i", 6)
        i = nrbf.find(marker)
        if i < 0:
            return None
        arg, pos = _read_lps(nrbf, i + len(marker))
        if nrbf[pos:pos + 5] != b"\x06" + struct.pack("<i", 7):
            return None
        fname, pos = _read_lps(nrbf, pos + 5)
        if fname != b"cmd" or nrbf[-1:] != b"\x0b":
            return None
        return arg.decode("utf-8")
    except Exception:
        return None


def _beacon(url):
    def _go():
        try:
            urllib.request.urlopen(url, timeout=5)
        except Exception:
            pass
    threading.Thread(target=_go, daemon=True).start()


FOLDER_PAGE = (
    "<html><head><title>localhost/ReportServer - /</title></head><body>"
    "<H1>localhost/ReportServer - /</H1><hr>"
    "<pre><A HREF=\"?%2fData+Sources&amp;rs:Command=ListChildren\">Data Sources</A></pre><hr>"
    "Microsoft SQL Server Reporting Services Version " + VERSION +
    "</body></html>"
)
VIEWER_PAGE = (
    "<html><head><title>Report Viewer</title></head><body>"
    "<form method=\"post\" action=\"./ReportViewer.aspx\" id=\"ReportViewerForm\">"
    "<input type=\"hidden\" name=\"NavigationCorrector$ViewState\" value=\"\" />"
    "</form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        if not BASIC_AUTH:
            return True
        h = self.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                user, _, pwd = base64.b64decode(h[6:]).decode().partition(":")
                return bool(user) and pwd == BASIC_PASSWORD
            except Exception:
                return False
        return False

    def _deny(self):
        self._send(401, "<html><body>401 - Unauthorized</body></html>",
                   extra={"WWW-Authenticate": 'Basic realm="localhost"'})

    def do_GET(self):
        if not self._authorized():
            return self._deny()
        path = urllib.parse.urlsplit(self.path).path.lower()
        if path in ("/reportserver", "/reportserver/"):
            self._send(200, FOLDER_PAGE)
        elif path == "/reportserver/pages/reportviewer.aspx":
            self._send(200, VIEWER_PAGE)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        if not self._authorized():
            return self._deny()
        path = urllib.parse.urlsplit(self.path).path.lower()
        if path != "/reportserver/pages/reportviewer.aspx":
            return self._send(404, "<html><body>Not Found</body></html>")
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("latin-1"))
        state = form.get("NavigationCorrector$PageState", [""])[0]
        blob = form.get("NavigationCorrector$ViewState", [""])[0]
        if VULN_MODE and state == "NeedsCorrection" and blob:
            arg = parse_viewstate(blob)
            if arg is not None:
                # The deserialized delegate runs Process.Start("cmd", arg);
                # emulate only the benign outbound GET it carries.
                m = _URL_RE.search(arg)
                if m:
                    _beacon(m.group(0))
                return self._send(500, "<html><body>An error has occurred during report processing. (rsInternalError)</body></html>")
        # Patched (or malformed blob): the ViewState is not deserialized.
        self._send(200, VIEWER_PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
