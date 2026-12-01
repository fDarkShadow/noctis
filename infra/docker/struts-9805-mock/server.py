#!/usr/bin/env python3
# Mock for CVE-2017-9805 (Apache Struts 2 REST plugin XStream deserialization, S2-052).
#
# Emulates the struts2-rest-showcase OrdersController at /orders/<id> and
# /struts2-rest-showcase/orders/<id>. An XML body (Content-Type application/xml) goes to
# the REST plugin's XStreamHandler.
#
# Vuln mode (Struts 2.5.12, XStream without type filtering): the body is parsed and, when
# it is the NativeString -> ... -> FilterIterator -> ImageIO$ContainsFilter gadget, the
# chain is "run" the way the JVM would run it:
#   * the filter reflectively invokes <class>.<name>() on the inner iterator's element;
#     only java.lang.ProcessBuilder.start on a ProcessBuilder element executes a command,
#     which the mock emulates by GETting the http:// URL found in the command (the
#     benign curl/wget OOB beacon) — nothing else is run; java.net.URL.openStream on a
#     URL element makes the "JVM" fetch that URL (the OS-independent sink);
#   * the chain always ends with Cipher casting the "foo" String, so the response is the
#     500 ConversionException carrying "java.lang.String cannot be cast to
#     java.security.Provider$Service".
# Patched mode (Struts 2.5.13+, XStream allow-list): NativeString is rejected with
# ForbiddenClassException before anything is built — no cast error, no callback.
import os
import re
import threading
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("STRUTS_MODE", "patched") == "vuln"
# STRUTS_SHELL_TOOLS=none emulates a minimal/Windows host with no curl/wget: a
# ProcessBuilder command still "runs" but cannot fetch anything, so only the pure-JVM
# java.net.URL.openStream() sink can call back.
SHELL_TOOLS = os.environ.get("STRUTS_SHELL_TOOLS", "curl,wget") != "none"

ORDERS_RE = re.compile(r"^(/struts2-rest-showcase)?/orders(/[^/?]*)?(\?.*)?$")
URL_RE = re.compile(r"https?://[^\s'\"<>|;&]+")

CAST_TRACE = (
    "<html><head><title>Struts Problem Report</title></head><body>\n"
    "<h2>Struts has detected an unhandled exception:</h2>\n"
    "<pre>com.thoughtworks.xstream.converters.ConversionException: "
    "java.lang.String cannot be cast to java.security.Provider$Service : "
    "java.lang.String cannot be cast to java.security.Provider$Service\n"
    "---- Debugging information ----\n"
    "message             : java.lang.String cannot be cast to java.security.Provider$Service\n"
    "cause-exception     : java.lang.ClassCastException\n"
    "class               : java.util.HashMap\n"
    "required-type       : java.util.HashMap\n"
    "converter-type      : com.thoughtworks.xstream.converters.collections.MapConverter\n"
    "path                : /map/entry\n"
    "\tat org.apache.struts2.rest.handler.XStreamHandler.toObject(XStreamHandler.java:72)\n"
    "\tat org.apache.struts2.rest.ContentTypeInterceptor.intercept(ContentTypeInterceptor.java:59)\n"
    "</pre></body></html>\n"
)

FORBIDDEN_TRACE = (
    "<html><head><title>Struts Problem Report</title></head><body>\n"
    "<pre>com.thoughtworks.xstream.security.ForbiddenClassException: "
    "jdk.nashorn.internal.objects.NativeString\n"
    "\tat com.thoughtworks.xstream.security.NoTypePermission.allows(NoTypePermission.java:26)\n"
    "\tat org.apache.struts2.rest.handler.XStreamHandler.toObject(XStreamHandler.java:89)\n"
    "</pre></body></html>\n"
)

ORDER_XML = (
    "<org.apache.struts2.rest.example.Order>"
    "<id>3</id><clientName>Bob</clientName><amount>33</amount>"
    "</org.apache.struts2.rest.example.Order>"
)


def _beacon(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _run_gadget(root):
    """Walk the S2-052 gadget like the JVM does. Returns True when the chain reached
    the Cipher cast (i.e. it was the gadget), firing the ProcessBuilder sink if present."""
    if root.tag != "map" or root.find(".//jdk.nashorn.internal.objects.NativeString") is None:
        return False
    outer = root.find(".//serviceIterator[@class='javax.imageio.spi.FilterIterator']")
    if outer is None:
        return False
    flt = outer.find("filter[@class='javax.imageio.ImageIO$ContainsFilter']")
    inner = outer.find("iter[@class='javax.imageio.spi.FilterIterator']")
    if flt is None or inner is None:
        return False
    m_class = (flt.findtext("method/class") or "").strip()
    m_name = (flt.findtext("method/name") or "").strip()
    elem = inner.find("next")
    if (elem is not None and elem.get("class") == "url"
            and m_class == "java.net.URL" and m_name == "openStream"):
        # The filter reflectively calls URL.openStream(): the JVM itself issues a GET.
        url = (elem.text or "").strip()
        if URL_RE.fullmatch(url):
            threading.Thread(target=_beacon, args=(url,), daemon=True).start()
    elif (SHELL_TOOLS and elem is not None and elem.get("class") == "java.lang.ProcessBuilder"
            and m_class == "java.lang.ProcessBuilder" and m_name == "start"):
        argv = [(s.text or "") for s in elem.findall("command/string")]
        # Only emulate the benign beacon: fetch an http(s) URL named in the command.
        for arg in argv:
            mo = URL_RE.search(arg)
            if mo:
                threading.Thread(target=_beacon, args=(mo.group(0),), daemon=True).start()
                break
    return True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if ORDERS_RE.match(self.path):
            self._send(200, ORDER_XML, "application/xml")
        else:
            self._send(200, "<html><body>Struts2 REST showcase</body></html>")

    def _handle_xml(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        ct = (self.headers.get("Content-Type", "") or "").lower()
        if not ORDERS_RE.match(self.path):
            self._send(404, "Not found", "text/plain")
            return
        if "xml" not in ct:
            self._send(415, "Unsupported Media Type", "text/plain")
            return
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            self._send(400, "Bad Request", "text/plain")
            return
        if root.tag == "org.apache.struts2.rest.example.Order":
            self._send(200 if self.command == "PUT" else 201, ORDER_XML, "application/xml")
            return
        if not VULN_MODE:
            # 2.5.13+: XStream allow-list rejects any non-whitelisted type.
            self._send(500, FORBIDDEN_TRACE)
            return
        if _run_gadget(root):
            self._send(500, CAST_TRACE)
        else:
            self._send(500, "<pre>com.thoughtworks.xstream.converters.ConversionException</pre>")

    def do_POST(self):
        self._handle_xml()

    def do_PUT(self):
        self._handle_xml()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
