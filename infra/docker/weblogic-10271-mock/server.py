#!/usr/bin/env python3
"""Oracle WebLogic Server wls-wsat mock for CVE-2017-10271 (noctis).

/wls-wsat/CoordinatorPortType (wls-wsat.war) passes the SOAP <work:WorkContext>
header to java.beans.XMLDecoder *synchronously*: the HTTP reply (a 500 SOAP
fault, the body is empty) is only sent once the decoded statements have run, so
Thread.sleep(3000) delays the reply by 3 s (measured 3.01 s vs 17 ms on
vulhub/weblogic:10.3.6.0-2017). The mock runs the two constructs the feed uses:
  <void class="java.lang.Thread" method="sleep"><long>N</long></void>
  <void class="java.net.URL"><string>U</string><void method="openStream"/></void>

WEBLOGIC_10271_MODE:
  vuln      10.3.6.0 without the October 2017 CPU: every construct runs.
  patched   with the CPU filter: <object>, <new>, <method>, <void> with an
            attribute other than "index" and non-byte <array> are rejected
            at once (HTTP 500, no delay, no fetch).
  tarpit    wls-wsat served, but every POST is delayed 4 s whatever it holds
            (WAF / tarpit): the sleep windows must not be satisfied.
  nowsat    WebLogic without wls-wsat deployed: 404 on the service path.
  slowfix   the CPU filter, but every reply is delayed 3.2 s (a slow server
            that is patched): control is slow, nothing may be reported.
"""
import os
import re
import time
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WEBLOGIC_10271_MODE", "patched")
if MODE not in ("vuln", "patched", "tarpit", "nowsat", "slowfix"):
    raise SystemExit("unknown WEBLOGIC_10271_MODE: %r" % MODE)

PATHS = ("/wls-wsat/CoordinatorPortType", "/wls-wsat/CoordinatorPortType11",
         "/wls-wsat/RegistrationPortTypeRPC", "/wls-wsat/ParticipantPortType")

PAGE = (
    "<html><head><title>Web Services</title></head><body>"
    "<h1>Welcome to the {http://docs.oasis-open.org/ws-tx/wscoor/2006/06}"
    "CoordinatorPortType home page</h1>"
    '<a href="/wls-wsat/CoordinatorPortType?WSDL">WSDL page</a></body></html>'
)
FAULT = (
    '<?xml version="1.0" encoding="UTF-8"?><S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/">'
    "<S:Body><S:Fault><faultcode>S:Server</faultcode><faultstring>%s</faultstring></S:Fault></S:Body></S:Envelope>"
)
NOT_FOUND = "<html><head><title>Error 404--Not Found</title></head><body></body></html>"


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def passes_filter(java):
    """WorkContextXmlInputAdapter.validate() with the October 2017 CPU."""
    for el in java.iter():
        name = _local(el.tag).lower()
        if name in ("object", "new", "method"):
            return False
        if name == "void" and any(a.lower() != "index" for a in el.attrib):
            return False
        cls = el.attrib.get("class")
        if name == "array" and cls is not None and cls.lower() != "byte":
            return False
    return True


def run_statements(java):
    for el in java:
        if _local(el.tag) != "void":
            continue
        cls = el.attrib.get("class")
        if cls == "java.lang.Thread" and el.attrib.get("method") == "sleep":
            n = el.find("long")
            if n is not None and (n.text or "").strip().isdigit():
                time.sleep(min(int(n.text), 10000) / 1000.0)
        elif cls == "java.net.URL":
            s = el.find("string")
            url = (s.text or "").strip() if s is not None else ""
            if re.match(r"https?://", url) and any(v.attrib.get("method") == "openStream" for v in el.findall("void")):
                try:
                    urllib.request.urlopen(url, timeout=5).read()
                except Exception:
                    pass


def process(body):
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return "ParseError"
    for wc in root.iter():
        if _local(wc.tag) != "WorkContext":
            continue
        for java in wc:
            if _local(java.tag) != "java":
                continue
            if MODE != "vuln" and not passes_filter(java):
                return "java.lang.IllegalStateException: Invalid context type [void]"
            if MODE == "vuln":
                run_statements(java)
    return "Missing or invalid context"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in PATHS and MODE != "nowsat":
            self._send(200, PAGE)
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if path not in PATHS or MODE == "nowsat":
            self._send(404, NOT_FOUND)
            return
        if MODE == "tarpit":
            time.sleep(4)
        elif MODE == "slowfix":
            time.sleep(3.2)
        msg = process(body)
        self._send(500, FAULT % msg, "text/xml;charset=utf-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
