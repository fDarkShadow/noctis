#!/usr/bin/env python3
"""Kentico Xperience 13 Staging SyncServer mock (CVE-2025-2747).

The real service is an ASMX web service protected by WSE 3.0: every call carries a
WS-Security UsernameToken, and the answer is a SOAP 1.1 envelope with WS-Addressing
headers (wsa:Action, wsa:MessageID, wsa:RelatesTo...). CVE-2025-2747 ("None" password
type, fixed in hotfix 13.0.178): a UsernameToken with a Username and NO Password element
is accepted, so the call reaches ProcessSynchronizationTaskData, which parses the posted
stagingTaskData as XML. An unclosed element there fails the parse and the result names
the element (.NET XmlException text).

KENTICO_MODE:
  vuln          hotfix < 178: a password-less UsernameToken naming the staging user
                (KENTICO_STAGING_USER, default admin) is accepted. Before 173 any user
                name works; the mock models 173-177, where only the staging user does.
  vuln_license  auth bypassed, but the instance has no valid licence: the method answers
                SyncServer.ErrorLicense (watchTowr: still vulnerable)
  patched       hotfix 178+: the password-less token is refused with the WSE
                authentication fault
  echo          not Kentico: answers 200 to everything and echoes the raw request
                (line, headers, body), raw + URL-decoded + HTML-unescaped
  echo_soap     not Kentico: a WS-Addressing SOAP stack whose fault quotes the request
                body HTML-escaped (the probe's "<tag>" comes back as "&lt;tag&gt;")
"""
import html
import os
import re
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KENTICO_MODE", "patched")
STAGING_USER = os.environ.get("KENTICO_STAGING_USER", "admin")
# KENTICO_BASE: virtual directory of the admin application (e.g. /Kentico13_Admin).
SYNC_PATH = os.environ.get("KENTICO_BASE", "") + "/CMSPages/Staging/SyncServer.asmx"
NS = "http://localhost/SyncWebService/SyncServer"

ENVELOPE = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
    'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
    'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
    'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
    "<soap:Header>"
    "<wsa:Action>{action}</wsa:Action>"
    "<wsa:MessageID>urn:uuid:{mid}</wsa:MessageID>"
    "<wsa:RelatesTo>urn:uuid:{rid}</wsa:RelatesTo>"
    "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>"
    '<wsse:Security><wsu:Timestamp wsu:Id="Timestamp-{tid}">'
    "<wsu:Created>2025-03-10T20:11:08Z</wsu:Created><wsu:Expires>2025-03-10T20:16:08Z</wsu:Expires>"
    "</wsu:Timestamp></wsse:Security>"
    "</soap:Header>"
    "<soap:Body>{body}</soap:Body>"
    "</soap:Envelope>"
)

AUTH_FAULT = (
    "<soap:Fault><faultcode xmlns:q0=\"http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-wssecurity-secext-1.0.xsd\">q0:FailedAuthentication</faultcode>"
    "<faultstring>The security token could not be authenticated or authorized</faultstring>"
    "<faultactor>http://{host}{path}</faultactor></soap:Fault>"
)

USERNAME_RE = re.compile(r"<(?:\w+:)?Username>(.*?)</(?:\w+:)?Username>", re.S)
PASSWORD_RE = re.compile(r"<(?:\w+:)?Password\b", re.S)
TASKDATA_RE = re.compile(r"<stagingTaskData>(.*?)</stagingTaskData>", re.S)
CDATA_RE = re.compile(r"^\s*<!\[CDATA\[(.*)\]\]>\s*$", re.S)
OPEN_RE = re.compile(r"<([A-Za-z_][\w.-]*)[^>]*?(/?)>")
CLOSE_RE = re.compile(r"</([A-Za-z_][\w.-]*)\s*>")


def envelope(action, body):
    return ENVELOPE.format(action=action, mid=uuid.uuid4(), rid=uuid.uuid4(),
                           tid=uuid.uuid4(), body=body)


def parse_task_data(data):
    """What ProcessSynchronizationTaskData answers for this stagingTaskData: the .NET
    XmlReader error when the document is not well formed (unclosed elements)."""
    m = CDATA_RE.match(data)
    if m:
        data = m.group(1)
    else:
        data = html.unescape(data)
    stack = []
    for tok in re.finditer(r"</?[A-Za-z_][^>]*>", data):
        t = tok.group(0)
        c = CLOSE_RE.fullmatch(t)
        if c:
            if stack and stack[-1] == c.group(1):
                stack.pop()
            continue
        o = OPEN_RE.fullmatch(t)
        if o and not o.group(2):
            stack.append(o.group(1))
    if not data.strip():
        return "Root element is missing."
    if stack:
        return ("Unexpected end of file has occurred. The following elements are not "
                "closed: %s. Line 1, position %d." % (", ".join(stack), len(data) + 1))
    return "Object reference not set to an instance of an object."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml; charset=utf-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _echo(self):
        raw = self.requestline + "\r\n" + str(self.headers).replace("\n", "\r\n")
        raw += self._read_body().decode("latin-1")
        out = ("<html><body><pre>" + raw + "</pre>\n"
               + urllib.parse.unquote_plus(urllib.parse.unquote(raw)) + "\n"
               + html.unescape(raw) + "</body></html>")
        self._send(200, out.encode("latin-1", "replace"), "text/html")

    def do_POST(self):
        if MODE == "echo":
            return self._echo()
        path = self.path.split("?")[0]
        if MODE == "echo_soap":
            raw = self._read_body().decode("utf-8", "replace")
            body = ("<soap:Fault><faultcode>soap:Client</faultcode><faultstring>Unable to "
                    "process request: %s</faultstring></soap:Fault>" % html.escape(raw))
            return self._send(500, envelope(
                "http://schemas.xmlsoap.org/ws/2004/08/addressing/fault", body))
        if path != SYNC_PATH:
            return self._send(404, "Not found", "text/plain")
        raw = self._read_body().decode("utf-8", "replace")
        fault = envelope("http://schemas.xmlsoap.org/ws/2004/08/addressing/fault",
                         AUTH_FAULT.format(host=self.headers.get("Host", ""), path=path))
        user = USERNAME_RE.search(raw)
        has_password = PASSWORD_RE.search(raw) is not None
        if MODE not in ("vuln", "vuln_license") or not user or has_password:
            # Hotfix 178+ refuses the password-less token; the mock does not model
            # the digest flow, so any token with a password is refused too.
            return self._send(500, fault)
        if user.group(1).strip() != STAGING_USER:
            return self._send(500, fault)
        if MODE == "vuln_license":
            result = "SyncServer.ErrorLicense"
        else:
            m = TASKDATA_RE.search(raw)
            result = parse_task_data(m.group(1) if m else "")
        body = ('<ProcessSynchronizationTaskDataResponse xmlns="%s">'
                "<ProcessSynchronizationTaskDataResult>%s</ProcessSynchronizationTaskDataResult>"
                "</ProcessSynchronizationTaskDataResponse>" % (NS, html.escape(result, quote=False)))
        self._send(200, envelope(NS + "/ProcessSynchronizationTaskDataResponse", body))

    def do_GET(self):
        if MODE == "echo":
            return self._echo()
        path = self.path.split("?")[0]
        if path == SYNC_PATH:
            return self._send(200, "<html><body><span><h1>SyncServer Web Service</h1></span>"
                                   "</body></html>", "text/html; charset=utf-8")
        self._send(200, "<html><body>Kentico Xperience</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
