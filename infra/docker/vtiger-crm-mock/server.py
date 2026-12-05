#!/usr/bin/env python3
"""vTiger CRM mock — CVE-2013-3215 (SOAP validateSession() authentication bypass).

Reproduces soap/vtigerolservice.php of vTiger CRM 5.4.0 (NuSOAP 0.7 server,
rpc/encoded) for the CheckEmailPermission operation:

    function CheckEmailPermission($username,$session) {
        if(!validateSession($username,$session)) return null;   // nil result
        ...
        return isPermitted(...) ? "allowed" : "denied";
    }

  vulnerable validateSession(): $server_sessionid = getServerSessionId($id);
      the vtiger_soapservice row is missing when the user never logged in with
      the Outlook plug-in -> null, and null == "" is true in PHP.
  fixed validateSession() (5.4.0 security patch): if(empty($sessionid)) return false;

The reply envelopes follow NuSOAP's serialisation: a string result is
<return xsi:type="xsd:string">allowed</return>, a null one
<return xsi:nil="true" xsi:type="xsd:string"/>.

VTIGER_MODE:
  vuln     5.4.0 in the web root, admin may send e-mail      -> "allowed"
  subdir   5.4.0 under /vtigercrm/, admin lacks the permission -> "denied"
  patched  5.4.0 with the security patch (empty session refused)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VTIGER_MODE", "patched")
VULN = MODE in ("vuln", "subdir")
PREFIX = "/vtigercrm" if MODE == "subdir" else ""
SOAP_PATH = PREFIX + "/soap/vtigerolservice.php"
PERMISSION = "denied" if MODE == "subdir" else "allowed"

# vtiger_soapservice: no Outlook plug-in session stored for any user.
STORED_SESSIONS = {}

ENVELOPE = (
    '<?xml version="1.0" encoding="ISO-8859-1"?>'
    '<SOAP-ENV:Envelope SOAP-ENV:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
    'xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" '
    'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
    'xmlns:SOAP-ENC="http://schemas.xmlsoap.org/soap/encoding/" '
    'xmlns:tns="urn:vtigerolservice">'
    '<SOAP-ENV:Body><ns1:{op}Response xmlns:ns1="http://www.vtiger.com/products/crm">'
    '{ret}</ns1:{op}Response></SOAP-ENV:Body></SOAP-ENV:Envelope>'
)
FAULT = (
    '<?xml version="1.0" encoding="ISO-8859-1"?>'
    '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">'
    '<SOAP-ENV:Body><SOAP-ENV:Fault><faultcode>SOAP-ENV:Client</faultcode>'
    '<faultactor></faultactor><faultstring>method \'{op}\' not defined in service</faultstring>'
    '<detail></detail></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>'
)


def field(xml, name):
    """Text of <name ...>text</name>, "" for an empty element, None if absent."""
    m = re.search(r"<%s\b[^>]*?(/>|>(.*?)</%s>)" % (name, name), xml, re.S)
    if not m:
        return None
    return "" if m.group(1) == "/>" else m.group(2)


def validate_session(username, session):
    if not VULN and not session:
        return False                      # if(empty($sessionid)) return false;
    stored = STORED_SESSIONS.get(username)  # None when no vtiger_soapservice row
    # PHP loose comparison: null == "" is true.
    return (stored if stored is not None else "") == (session or "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == SOAP_PATH:
            self._send(200, "<html><head><title>vtigerolservice</title></head>"
                            "<body><h1>vtigerolservice</h1></body></html>")
        elif path in (PREFIX + "/", PREFIX + "/index.php"):
            self._send(200, "<html><head><title>vtiger CRM 5 - Commercial Open Source CRM"
                            "</title></head><body>vtiger CRM 5.4.0</body></html>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != SOAP_PATH:
            self._send(404, "<h1>Not Found</h1>")
            return
        length = int(self.headers.get("Content-Length") or 0)
        xml = self.rfile.read(length).decode("utf-8", "replace")
        m = re.search(r"<(?:\w+:)?(\w+)\b[^>]*>\s*<username\b", xml)
        op = m.group(1) if m else ""
        if op != "CheckEmailPermission":
            self._send(500, FAULT.format(op=op), "text/xml; charset=ISO-8859-1")
            return
        username = field(xml, "username") or ""
        session = field(xml, "session")
        if validate_session(username, session):
            ret = '<return xsi:type="xsd:string">%s</return>' % PERMISSION
        else:
            ret = '<return xsi:nil="true" xsi:type="xsd:string"/>'
        self._send(200, ENVELOPE.format(op=op, ret=ret), "text/xml; charset=ISO-8859-1")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
