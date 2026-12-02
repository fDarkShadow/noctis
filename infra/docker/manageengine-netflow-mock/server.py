#!/usr/bin/env python3
"""ManageEngine NetFlow Analyzer — report servlets mock
(CVE-2014-5445 CSVServlet / CReportPDFServlet, CVE-2014-5446 DisplayChartPDF).

NETFLOW_MODE=vuln     the servlets open the schFilePath / filename parameter
                      without validation and stream the raw file bytes.
NETFLOW_MODE=patched  absolute paths and traversal sequences are rejected (403),
                      as in the fixed build.

Run-time knobs for the vuln mode (inventory container_env):
  NETFLOW_OS=windows|windows2000|linux   which OS the JVM runs on (default
                               windows): on Windows "\\" is a separator and "/x"
                               resolves on the install drive; on Linux "\\" is a
                               plain file-name character. windows2000 has
                               C:\\boot.ini and C:\\WINNT\\win.ini (no C:\\windows)
  NETFLOW_DRIVE=C|D            Windows install drive (default C): drive-relative
                               paths resolve there; OS files only exist on C:
  NETFLOW_VULN_ENDPOINTS=all|csv|pdf|chart   which servlet is vulnerable (default all)
  NETFLOW_REJECT_RAW=1         answer 400 to a raw "\\" or a literal "../" in the
                               request line (strict connector / WAF) — only the
                               percent-encoded payloads pass

Patched-mode knob:
  NETFLOW_PATCHED_STYLE=reject|login  reject (default) answers 403/404; login
                               answers 200 with the login page (a build that
                               bounces unauthenticated servlet calls to the UI)
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("NETFLOW_MODE", "patched") == "vuln"
TARGET_OS = os.environ.get("NETFLOW_OS", "windows").lower()
VULN_ENDPOINTS = os.environ.get("NETFLOW_VULN_ENDPOINTS", "all").lower()
REJECT_RAW = os.environ.get("NETFLOW_REJECT_RAW", "0") == "1"
INSTALL_DRIVE = os.environ.get("NETFLOW_DRIVE", "C").lower()
PATCHED_STYLE = os.environ.get("NETFLOW_PATCHED_STYLE", "reject").lower()

# DisplayChartPDF resolves filename= under the product's chart directory.
CHART_DIR = "/opt/ManageEngine/NetFlow/webapps/netflow/reports/charts"

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    "[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "netflow:x:1000:1000:NetFlow Analyzer:/opt/ManageEngine:/bin/sh\n"
)
LOGIN_PAGE = (
    "<html><head><title>Login - Netflow Analyzer</title></head>"
    "<body>ManageEngine NetFlow Analyzer login</body></html>"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Windows 2000 Server\"\r\n"
)
FILES = {
    "windows": {"/windows/win.ini": WIN_INI},
    "windows2000": {"/winnt/win.ini": WIN_INI, "/boot.ini": BOOT_INI},
    "linux": {"/etc/passwd": PASSWD},
}


def _open(path, relative_to=None):
    """Mimic java.io.File on the configured OS and return the file content."""
    drive = INSTALL_DRIVE
    if TARGET_OS.startswith("windows"):
        path = path.replace("\\", "/").lower()
        if len(path) > 1 and path[1] == ":":
            drive, path = path[0], path[2:]
        if drive != "c":
            return None  # OS files live on C: only
    if relative_to is not None and not path.startswith("/"):
        path = posixpath.join(relative_to, path)
    if not path.startswith("/"):
        return None
    return FILES[TARGET_OS].get(posixpath.normpath(path))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if REJECT_RAW and ("\\" in self.path or "../" in self.path):
            self._send(400, "Invalid character found in the request target")
            return
        url = urlsplit(self.path)
        qs = parse_qs(url.query)  # percent-decodes %5c / %2f, like the servlet container
        relative_to = None
        if url.path == "/netflow/servlet/CSVServlet":
            value, kind, ct = qs.get("schFilePath", [""])[0], "csv", "text/csv"
        elif url.path == "/netflow/servlet/CReportPDFServlet":
            value, kind, ct = qs.get("schFilePath", [""])[0], "pdf", "application/pdf"
        elif url.path == "/netflow/servlet/DisplayChartPDF":
            value, kind, ct = qs.get("filename", [""])[0], "chart", "application/pdf"
            relative_to = CHART_DIR
        elif url.path in ("/", "/netflow/", "/netflow/jspui/NetworkSnapShot.jsp"):
            self._send(200, LOGIN_PAGE, "text/html")
            return
        else:
            self._send(404, "Not found")
            return

        enabled = VULN_ENDPOINTS in ("all", kind)
        if not VULN_MODE and PATCHED_STYLE == "login":
            self._send(200, LOGIN_PAGE, "text/html")
            return
        if not VULN_MODE or not enabled:
            # Fixed build: only report files under the product directory.
            if ".." in value or value.startswith(("/", "\\")) or ":" in value:
                self._send(403, "Invalid file path")
            else:
                self._send(404, "File not found")
            return

        content = _open(value, relative_to)
        if content:
            self._send(200, content, ct)
        else:
            self._send(404, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
