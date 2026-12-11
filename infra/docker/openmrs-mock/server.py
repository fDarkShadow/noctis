#!/usr/bin/env python3
# Also serves CVE-2020-5733/5732 (Data Exchange export/import reachable without login).
# Mock for CVE-2018-19276 (OpenMRS REST Web Services XStream deserialization, pre-auth).
#
# Emulates OpenMRS under the /openmrs Tomcat context (OPENMRS_CONTEXT, "" = root
# context). An XML body (Content-Type application/xml) POSTed to /ws/rest/v1/<resource>
# is converted by the REST module's XStream before authentication.
#
# Vuln mode (unfiltered XStream): when the body is the NativeString -> ... ->
# FilterIterator -> ImageIO$ContainsFilter gadget, the chain is "run" the way the JVM
# would run it:
#   * the filter reflectively invokes <class>.<name>() on the inner iterator's element;
#     only java.lang.ProcessBuilder.start on a ProcessBuilder element executes a command,
#     which the mock emulates by GETting the http(s) URL found in the command (the benign
#     curl/wget OOB beacon) — nothing else is run; java.net.URL.openStream on a URL
#     element makes the "JVM" fetch that URL (the OS-independent sink);
#   * the chain always ends with Cipher casting the "foo" String, so the REST error
#     handler answers 500 with "java.lang.String cannot be cast to
#     java.security.Provider$Service".
# Patched mode (XStream security framework): NativeString is rejected with
# ForbiddenClassException before anything is built — still a 500, but no cast error and
# no callback. An empty body answers the same 500 StreamException in both modes (the
# NASL's precondition, which is why the feed does not rely on it).
import json
import os
import re
import threading
import html
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("OPENMRS_MODE", "patched") == "vuln"
CONTEXT = os.environ.get("OPENMRS_CONTEXT", "/openmrs").rstrip("/")

REST_RE = re.compile(r"^" + re.escape(CONTEXT) + r"/ws/rest/v1/[A-Za-z0-9_/-]+(\?.*)?$")
URL_RE = re.compile(r"https?://[^\s'\"<>|;&]+")
CONTROLLER = "org.openmrs.module.webservices.rest.web.v1_0.controller.BaseRestController:113"


def _error(message, detail):
    return json.dumps({"error": {"message": message, "code": CONTROLLER, "detail": detail}})


CAST_ERROR = _error(
    "[java.lang.String cannot be cast to java.security.Provider$Service : "
    "java.lang.String cannot be cast to java.security.Provider$Service]",
    "com.thoughtworks.xstream.converters.ConversionException: "
    "java.lang.String cannot be cast to java.security.Provider$Service : "
    "java.lang.String cannot be cast to java.security.Provider$Service\n"
    "---- Debugging information ----\n"
    "message             : java.lang.String cannot be cast to java.security.Provider$Service\n"
    "cause-exception     : java.lang.ClassCastException\n"
    "class               : java.util.HashMap\n"
    "converter-type      : com.thoughtworks.xstream.converters.collections.MapConverter\n"
    "path                : /map/entry\n"
    "\tat com.thoughtworks.xstream.core.TreeUnmarshaller.convert(TreeUnmarshaller.java:79)\n",
)

FORBIDDEN_ERROR = _error(
    "[jdk.nashorn.internal.objects.NativeString]",
    "com.thoughtworks.xstream.security.ForbiddenClassException: "
    "jdk.nashorn.internal.objects.NativeString\n"
    "\tat com.thoughtworks.xstream.security.NoTypePermission.allows(NoTypePermission.java:26)\n",
)

EMPTY_ERROR = _error(
    "[ : input contained no data]",
    "com.thoughtworks.xstream.io.StreamException:  : input contained no data\n",
)

UNAUTH_ERROR = _error("User is not logged in", "")


def _beacon(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _run_gadget(root):
    """Walk the gadget like the JVM does. Returns True when the chain reached the
    Cipher cast (i.e. it was the gadget), firing the sink if it is a fetching one."""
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
        url = (elem.text or "").strip()
        if URL_RE.fullmatch(url):
            threading.Thread(target=_beacon, args=(url,), daemon=True).start()
    elif (elem is not None and elem.get("class") == "java.lang.ProcessBuilder"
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

    def _send(self, code, body, ct="application/json;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _merge_visits(self):
        # CVE-2014-8071 (9): coreapps/mergeVisits.page puts returnUrl into an inline
        # <script> string. Vulnerable: raw; patched: HTML/JS-escaped.
        q = urllib.parse.urlsplit(self.path).query
        ret = urllib.parse.parse_qs(q).get("returnUrl", [""])[0]
        if not VULN_MODE:
            ret = html.escape(ret).replace("/", "\\/")
        self._send(200, "<html><head><title>OpenMRS - Merge Visits</title></head><body>"
                        "<script>var returnUrl = '" + ret + "';</script>"
                        "OpenMRS Platform</body></html>", "text/html")

    def _login_redirect(self):
        body = b""
        self.send_response(302)
        self.send_header("Location", CONTEXT + "/login.htm")
        self.send_header("Content-Length", "0")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urllib.parse.urlsplit(self.path).path == CONTEXT + "/coreapps/mergeVisits.page":
            self._merge_visits()
        elif urllib.parse.urlsplit(self.path).path == CONTEXT + "/module/dataexchange/import.form":
            # CVE-2020-5732: vulnerable serves the import form without login.
            if VULN_MODE:
                self._send(200, "<html><head><title>Data Exchange - Import</title></head><body>"
                                "<form method=\"post\" enctype=\"multipart/form-data\">"
                                "<input type=\"file\" name=\"file\"/></form></body></html>", "text/html")
            else:
                self._login_redirect()
        elif REST_RE.match(self.path):
            self._send(401, UNAUTH_ERROR)
        elif self.path.rstrip("/") == CONTEXT or self.path.startswith(CONTEXT + "/login"):
            self._send(200, "<html><head><title>OpenMRS - Login</title></head>"
                            "<body>OpenMRS Platform</body></html>", "text/html")
        else:
            self._send(404, "<html><body>HTTP Status 404 - Not Found</body></html>", "text/html")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        ct = (self.headers.get("Content-Type", "") or "").lower()
        if urllib.parse.urlsplit(self.path).path == CONTEXT + "/module/dataexchange/export.form":
            # CVE-2020-5733: vulnerable exports concept data without login.
            if VULN_MODE:
                self._send(201, '{"concept":[{"concept_id":1,"concept_datatype_id":4,"retired":0}]}')
            else:
                self._login_redirect()
            return
        if not REST_RE.match(self.path):
            self._send(404, "<html><body>HTTP Status 404 - Not Found</body></html>", "text/html")
            return
        if "xml" not in ct:
            # JSON bodies are not run through XStream; unauthenticated → 401.
            self._send(401, UNAUTH_ERROR)
            return
        if not body.strip():
            self._send(500, EMPTY_ERROR)
            return
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            self._send(500, _error("[ParseError]", "com.thoughtworks.xstream.io.StreamException"))
            return
        if not VULN_MODE:
            self._send(500, FORBIDDEN_ERROR)
            return
        if _run_gadget(root):
            self._send(500, CAST_ERROR)
        else:
            self._send(500, _error("[ConversionException]",
                                   "com.thoughtworks.xstream.converters.ConversionException"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
