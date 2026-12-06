#!/usr/bin/env python3
"""Oracle WebLogic Server mock for CVE-2019-2725 (noctis).

/_async/AsyncResponseService (bea_wls9_async_response.war) hands the SOAP
<work:WorkContext> header to java.beans.XMLDecoder. A real server answers the
POST at once (200 on vulhub 10.3.6, 202 in some writeups; empty body) and processes the WorkContext on another thread,
so nothing about the deserialization ever shows up in the HTTP reply: no
reflected class name, no timing difference (Thread.sleep(3000) returns in 4 ms
on vulhub/weblogic:10.3.6.0-2017). The only external effect a benign probe can
have is a constructor that makes a network request, such as the bundled Spring
ClassPathXmlApplicationContext(<url>) fetching its config location.

WEBLOGIC_2725_MODE:
  vuln         10.3.6.0, no patch: any XMLDecoder construct runs.
  vuln_10271   10.3.6.0 with only the CVE-2017-10271 fix: <object>, <new>,
               <method>, <void> with a non-index attribute and non-byte <array>
               are rejected, <class> still passes (the CVE-2019-2725 bypass).
  patched_cpu  10.3.6.0 with the CVE-2019-2725 fix: <class> is rejected too.
               Same version string as vuln, so only the OOB proof tells them apart.
  patched      12.2.1.3.0 (unaffected release), same filter as patched_cpu.

WEBLOGIC_2725_COLD=N: the first N console requests get the "Deploying
Application" placeholder (cold console).

Every mode serves the async service page on GET and the console login page.
"""
import os
import re
import threading
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Cold console: the first N requests to the console login page get the
# "Deploying Application" placeholder a freshly started WebLogic serves.
COLD_LEFT = int(os.environ.get("WEBLOGIC_2725_COLD", "0"))

DEPLOYING_PAGE = (
    "<HTML><HEAD><TITLE>Deploying Application</TITLE>"
    '<META http-equiv="Refresh" content="2" /></HEAD><BODY>'
    "<H2> Deploying application for /console/login/LoginForm.jsp... </H2>"
    "This application is deployed on the first access.</BODY></HTML>"
)

MODE = os.environ.get("WEBLOGIC_2725_MODE", "patched")
if MODE not in ("vuln", "vuln_10271", "patched_cpu", "patched"):
    raise SystemExit("unknown WEBLOGIC_2725_MODE: %r" % MODE)

VERSION = "12.2.1.3.0" if MODE == "patched" else "10.3.6.0"

ASYNC_PATH = "/_async/AsyncResponseService"

# Constructors that fetch a String URL argument (Spring resolves http: locations
# through UrlResource), and java.net.URL used with openStream.
SPRING_CTX = (
    "com.bea.core.repackaged.springframework.context.support.ClassPathXmlApplicationContext",
    "com.bea.core.repackaged.springframework.context.support.FileSystemXmlApplicationContext",
)

ASYNC_PAGE = (
    "<html><head><title>Web Services</title></head><body>"
    "<h1>Welcome to the {http://www.bea.com/async/AsyncResponseService}"
    "AsyncResponseService home page</h1>"
    '<a href="/_async/AsyncResponseService?WSDL">WSDL page</a>'
    "</body></html>"
)

LOGIN_PAGE = (
    "<html><head><title>Oracle WebLogic Server Administration Console</title></head>"
    "<body><form method=\"post\" action=\"j_security_check\"></form>"
    "<div id=\"footer\"><p id=\"footerVersion\">WebLogic Server Version: "
    + VERSION + "</p></div></body></html>"
)

NOT_FOUND = "<html><head><title>Error 404--Not Found</title></head><body></body></html>"


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def passes_filter(java):
    """WorkContextXmlInputAdapter.validate() as each patch level applies it."""
    if MODE == "vuln":
        return True
    for el in java.iter():
        name = _local(el.tag).lower()
        if name in ("object", "new", "method"):
            return False
        if name == "void" and any(a.lower() != "index" for a in el.attrib):
            return False
        cls = el.attrib.get("class")
        if name == "array" and cls is not None and cls.lower() != "byte":
            return False
        if name == "class" and MODE != "vuln_10271":
            return False  # the CVE-2019-2725 fix
    return True


def _string(el):
    s = el.find("string")
    return (s.text or "").strip() if s is not None else None


def urls_fetched(java):
    """URLs the decoded object graph would fetch (only the constructs above)."""
    out = []
    for el in java.iter():
        tag = _local(el.tag)
        if tag == "class":
            # <class><string>C</string><void><string>U</string></void></class>
            cls = _string(el)
            void = el.find("void")
            if cls in SPRING_CTX and void is not None and not void.attrib:
                out.append(_string(void))
        elif tag in ("void", "object") and el.attrib.get("class") == "java.net.URL":
            # <void class="java.net.URL"><string>U</string><void method="openStream"/></void>
            if any(v.attrib.get("method") == "openStream" for v in el.findall("void")):
                out.append(_string(el))
    return [u for u in out if u and re.match(r"https?://", u)]


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass  # not a bean definition / unreachable: the context fails, like on a real server


def process_workcontext(body):
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return
    for wc in root.iter():
        if _local(wc.tag) != "WorkContext":
            continue
        for java in wc:
            if _local(java.tag) != "java" or not passes_filter(java):
                continue
            for url in urls_fetched(java):
                _fetch(url)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._read_body()
        if path == ASYNC_PATH:
            # Accepted at once; the WorkContext is decoded on another thread.
            threading.Thread(target=process_workcontext, args=(body,), daemon=True).start()
            self._send(202, "")
        else:
            self._send(404, NOT_FOUND, "text/html")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == ASYNC_PATH:
            self._send(200, ASYNC_PAGE, "text/html")
        elif path == "/console/login/LoginForm.jsp":
            global COLD_LEFT
            if COLD_LEFT > 0:
                COLD_LEFT -= 1
                self._send(200, DEPLOYING_PAGE, "text/html")
            else:
                self._send(200, LOGIN_PAGE, "text/html")
        else:
            self._send(404, NOT_FOUND, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
