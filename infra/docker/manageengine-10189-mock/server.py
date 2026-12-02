#!/usr/bin/env python3
"""Mock ManageEngine Desktop Central — CVE-2020-10189.

Models the two servlets of the SRC-2020-0011 chain:

* POST /mdm/client/v1/mdmLogUploader?udid=..&filename=.. — MDMLogUploaderServlet.
  The upload directory is server_home/mdm-logs/<customer>/<device>_<udid>; the
  filename must be logger.txt / logger.zip / mdmlogs.zip /
  managedprofile_mdmlogs.zip. Vulnerable builds resolve ".." in the udid, so
  udid=si\\..\\..\\..\\webapps\\DesktopCentral\\_chart writes into the cewolf
  chart cache. Patched builds (10.0.479) answer 403 "Request Refused" to a udid
  carrying a path separator or "..".
* GET /cewolf/?img=<id> — FileStorage.getChartImage() reads
  basePath + "_chart" + id and deserializes it. The mock cannot run Java, so it
  checks the stored file is a well-formed CommonsBeanutils1 stream (PriorityQueue,
  BeanComparator, TemplatesImpl, a translet class whose byte[] length and URL
  constant are consistent) and then does what the translet's <clinit> does:
  one HTTP GET to the URL in its CONSTANT_Utf8.

Modes (MANAGEENGINE_MODE):
  vuln      build 100465, upload traversal + deserialization.
  patched   build 100479, traversal refused, cewolf never deserializes.
  filtered  build 100465 (looks vulnerable) and the upload works, but the JVM
            refuses the gadget (serial filter): no callback. With OOB on the
            feed must stay clean instead of falling back to the build.
"""
import os
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MANAGEENGINE_MODE", "patched")
VULN_MODE = MODE == "vuln"
TRAVERSAL_OK = MODE in ("vuln", "filtered")
BUILD = "100479" if MODE == "patched" else "100465"
ALLOWED_NAMES = {"logger.txt", "logger.zip", "mdmlogs.zip", "managedprofile_mdmlogs.zip"}
CHART_DIR = ("webapps", "DesktopCentral", "_chart")

LOGIN_PAGE = f"""<html><head><title>ManageEngine Desktop Central 10</title></head>
<body><form name="login" action="/j_security_check" method="post">
<input type="hidden" name="buildNum" id="buildNum" value="{BUILD}"/>
<input type="text" name="j_username"/><input type="password" name="j_password"/>
</form><div class="footer">ManageEngine Desktop Central</div></body></html>"""

JAVA_MAGIC = b"\xac\xed\x00\x05"
MARKERS = (
    b"java.util.PriorityQueue",
    b"org.apache.commons.beanutils.BeanComparator",
    b"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
    b"com/sun/org/apache/xalan/internal/xsltc/runtime/AbstractTranslet",
)
# CONSTANT_String #10 → CONSTANT_Utf8 #10: the URL the translet opens.
URL_CONST = b"\x08\x00\x0a\x01"
STREAM_FOOTER = b"\x78\x71\x00\x7e\x00\x0d\x78"

lock = threading.Lock()
chart_files = {}  # filename -> bytes, i.e. <server_home>/webapps/DesktopCentral/_chart/<name>


def resolve_upload_dir(udid):
    """server_home-relative directory the servlet would write to, or None."""
    parts = ["mdm-logs", "1"]
    for seg in re.split(r"[\\/]", "device_" + udid):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return tuple(parts)


def gadget_url(data):
    """URL the planted translet would open, or None if the stream is not a
    consistent CommonsBeanutils1 / TemplatesImpl gadget."""
    if not data.startswith(JAVA_MAGIC) or not all(m in data for m in MARKERS):
        return None
    start = data.find(b"\xca\xfe\xba\xbe")
    if start < 4:
        return None
    length = int.from_bytes(data[start - 4:start], "big")
    cls = data[start:start + length]
    tail = data[start + length:]
    # After the byte[] comes TemplatesImpl._class (TC_NULL) then _name (TC_STRING).
    if len(cls) != length or not tail.startswith(b"\x70\x74"):
        return None
    # ...and the stream must be complete: TemplatesImpl writeObject block end,
    # the second queue slot (back-reference) and the PriorityQueue footer.
    if not tail.endswith(STREAM_FOOTER):
        return None
    pos = cls.find(URL_CONST)
    if pos < 0:
        return None
    n = int.from_bytes(cls[pos + 4:pos + 6], "big")
    raw = cls[pos + 6:pos + 6 + n]
    if len(raw) != n or not re.fullmatch(rb"https?://[\x21-\x7e]+", raw):
        return None
    # The bytes right after the constant must start the next constant (Methodref tag 10).
    if cls[pos + 6 + n:pos + 7 + n] != b"\x0a":
        return None
    return raw.decode("ascii")


def fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read(256)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        if parts.path in ("/", "/configurations.do"):
            self._send(200, LOGIN_PAGE)
        elif parts.path == "/cewolf/" or parts.path == "/cewolf":
            img = qs.get("img", [""])[0].lstrip("\\/")
            with lock:
                data = chart_files.get(img)
            if data is None:
                self._send(404, "<html><body>Chart not found</body></html>")
                return
            if VULN_MODE:
                url = gadget_url(data)
                if url:
                    fetch(url)  # synchronous, like readObject() in the request
            self._send(200, b"", "image/png")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        data = self._body()
        if parts.path != "/mdm/client/v1/mdmLogUploader":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        udid = qs.get("udid", [""])[0]
        name = qs.get("filename", [""])[0].lower()
        if name not in ALLOWED_NAMES:
            self._send(403, "Request Refused")
            return
        if not TRAVERSAL_OK and re.search(r"[\\/]|\.\.", udid):
            self._send(403, "Request Refused")
            return
        target = resolve_upload_dir(udid)
        if target is None:
            self._send(403, "Request Refused")
            return
        if target == CHART_DIR:
            with lock:
                chart_files[name] = data
            dump = os.environ.get("MOCK_DUMP_DIR")
            if dump:
                with open(os.path.join(dump, name), "wb") as fh:
                    fh.write(data)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
