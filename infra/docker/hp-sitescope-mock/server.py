#!/usr/bin/env python3
"""HP SiteScope Axis SOAP mock — loadFileContent file read (CVE-2012-3263, ZDI-12-177).

SITESCOPE_MODE:
  vuln         — 11.10-11.12: /SiteScope/services/APIMonitorImpl accepts the
                 loadFileContent call without authentication and returns the
                 named file (canned /etc/passwd) in <loadFileContentReturn>.
                 Relative names (the NASL's "etc/passwd") are resolved against
                 the SiteScope directory and fail, as on a real install.
  vuln_windows — as vuln, on Windows: /etc/passwd is missing, c:\\windows\\win.ini
                 is there (canned) — exercises the feed's win.ini branch.
  patched      — fixed release: SOAP calls without credentials get an Axis fault
                 that names the operation (and echoes nothing of the file).

getSiteScopeConfiguration (POST /SiteScope/services/APISiteScopeImpl): vuln modes return a
MIME multipart reply (SOAP part pointing to cid:<ID>, zip attachment); patched returns a fault.
getFileInternal (POST /SiteScope/services/APISiteScopeImpl, nil arguments): vuln modes answer an Axis fault
whose detail names the host (ns3:hostname), patched answers an authentication fault without it.
SITESCOPE_ATTACH=text makes the attachment a plain-text part (no zip signature).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SITESCOPE_MODE", "patched")
ATTACH = os.environ.get("SITESCOPE_ATTACH", "zip")
CONFIG_PATH = "/SiteScope/services/APISiteScopeImpl"
CFG_RE = re.compile(r"<impl:getSiteScopeConfiguration\b")
FILE_INTERNAL_RE = re.compile(r"<impl:getFileInternal\b")

SERVICE_PATH = "/SiteScope/services/APIMonitorImpl"

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)
FAKE_WININI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
)

IN0_RE = re.compile(r"<impl:loadFileContent\b.*?<in0\b[^>]*>(.*?)</in0>", re.S)

ENV_OPEN = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
    ' xmlns:xsd="http://www.w3.org/2001/XMLSchema"'
    ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>'
)
ENV_CLOSE = "</soapenv:Body></soapenv:Envelope>"


def fault(msg):
    return ENV_OPEN + (
        "<soapenv:Fault><faultcode>soapenv:Server.userException</faultcode>"
        "<faultstring>%s</faultstring><detail><ns1:hostname "
        'xmlns:ns1="http://xml.apache.org/axis/">sitescope</ns1:hostname>'
        "</detail></soapenv:Fault>" % html.escape(msg)
    ) + ENV_CLOSE


def config_reply():
    """MIME multipart/related reply the way Axis sends an attachment."""
    import io
    import zipfile
    cid = "A3C1F0B2D4E5"
    boundary = "----=_Part_7_1083928331.1354000000000"
    if ATTACH == "zip":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("persistency/groups/_master.mg", "_name=SiteScope\n")
            z.writestr("templates.os/Linux.xml", "<template/>\n")
        attach = buf.getvalue()
    else:
        attach = b"configuration unavailable\n"
    soap = (ENV_OPEN + '<ns1:getSiteScopeConfigurationResponse soapenv:encodingStyle='
            '"http://schemas.xmlsoap.org/soap/encoding/" xmlns:ns1="http://Api.freshtech.COM">'
            '<getSiteScopeConfigurationReturn href="cid:%s"/></ns1:getSiteScopeConfigurationResponse>'
            % cid + ENV_CLOSE)
    body = (("--%s\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Transfer-Encoding: binary\r\n"
             "Content-Id: <ROOT123@axis>\r\n\r\n%s\r\n--%s\r\nContent-Type: application/octet-stream\r\n"
             "Content-Transfer-Encoding: binary\r\nContent-Id: <%s>\r\n\r\n" % (boundary, soap, boundary, cid)).encode()
            + attach + ("\r\n--%s--\r\n" % boundary).encode())
    ctype = 'multipart/related; type="text/xml"; start="<ROOT123@axis>"; boundary="%s"' % boundary
    return body, ctype


def read_file(name):
    if MODE == "vuln_windows":
        if name.replace("/", "\\").lower() == "c:\\windows\\win.ini":
            return FAKE_WININI
    elif name == "/etc/passwd":
        return FAKE_PASSWD
    raise FileNotFoundError(name)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == SERVICE_PATH:
            self._send(200, "<h1>APIMonitorImpl</h1><p>Hi there, this is an AXIS service!</p>",
                       "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if self.path.split("?")[0] == CONFIG_PATH and FILE_INTERNAL_RE.search(body):
            if MODE == "patched":
                self._send(500, ENV_OPEN + "<soapenv:Fault><faultcode>soapenv:Server.userException</faultcode>"
                           "<faultstring>Authentication failed</faultstring></soapenv:Fault>" + ENV_CLOSE)
            else:
                self._send(500, ENV_OPEN + "<soapenv:Fault><faultcode>soapenv:Server.userException</faultcode>"
                           "<faultstring>java.lang.NullPointerException</faultstring><detail>"
                           '<ns3:hostname xmlns:ns3="http://xml.apache.org/axis/">sitescope-host01</ns3:hostname>'
                           "</detail></soapenv:Fault>" + ENV_CLOSE)
            return
        if self.path.split("?")[0] == CONFIG_PATH and CFG_RE.search(body):
            if MODE == "patched":
                self._send(500, fault("Authentication failed: getSiteScopeConfiguration requires a valid SiteScope login"))
            else:
                data, ctype = config_reply()
                self._send(200, data, ctype)
            return
        if self.path.split("?")[0] != SERVICE_PATH:
            self._send(404, "Not found", "text/plain")
            return
        m = IN0_RE.search(body)
        if not m:
            self._send(500, fault("No such operation"))
            return
        if MODE == "patched":
            self._send(500, fault("Authentication failed: loadFileContent requires a valid SiteScope login"))
            return
        name = html.unescape(m.group(1))
        try:
            content = read_file(name)
        except FileNotFoundError:
            self._send(500, fault("java.io.FileNotFoundException: %s (No such file or directory)" % name))
            return
        resp = ENV_OPEN + (
            '<ns1:loadFileContentResponse soapenv:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"'
            ' xmlns:ns1="http://Api.freshtech.COM">'
            '<loadFileContentReturn xsi:type="xsd:string">%s</loadFileContentReturn>'
            "</ns1:loadFileContentResponse>" % html.escape(content, quote=False)
        ) + ENV_CLOSE
        self._send(200, resp)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
