#!/usr/bin/env python3
"""GeoServer WFS mock for CVE-2024-36401 (property name expression injection).

Modes (GEOSERVER_MODE):
  vuln     — GeoServer < 2.23.6: valueReference is a JXPath expression with Java
             functions. A Java object built by the expression fails the cast to
             AttributeDescriptor and the OWS exception report quotes the JVM
             message; openStream(java.net.URL.new('<url>')) fetches the URL.
  patched  — fixed GeoServer: no function resolves, "No such attribute: <ref>".
  vuln_blind — vulnerable, but the exception text is replaced by a generic error
             (proxy error page): only the OOB callback proves it.
  echo     — a generic reflector: answers 200 with the raw request line quoted
             (honeypot / debug page) — must stay clean (#2353).

The capabilities advertise only tiger:poi (no sf:archsites demo layer), so the
feed has to read the type name from them; an unknown type gets GeoServer's
"Unknown namespace" / "Feature type ... unknown" error.
"""
import os
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from xml.sax.saxutils import escape

from mocklib import serve

MODE = os.environ.get("GEOSERVER_MODE", "patched")
TYPENAME = "tiger:poi"

CAPS = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<wfs:WFS_Capabilities version="2.0.0" xmlns:wfs="http://www.opengis.net/wfs/2.0" '
    'xmlns="http://www.opengis.net/wfs/2.0" xmlns:ows="http://www.opengis.net/ows/1.1" '
    'xmlns:tiger="http://www.census.gov">'
    '<ows:ServiceIdentification><ows:Title>GeoServer Web Feature Service</ows:Title>'
    '<ows:ServiceType>WFS</ows:ServiceType></ows:ServiceIdentification>'
    '<FeatureTypeList><FeatureType xmlns:tiger="http://www.census.gov">'
    '<Name>' + TYPENAME + '</Name><Title>Manhattan (NY) points of interest</Title>'
    '<DefaultCRS>urn:ogc:def:crs:EPSG::4326</DefaultCRS></FeatureType></FeatureTypeList>'
    '</wfs:WFS_Capabilities>'
)


def exception_report(code, text):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ows:ExceptionReport xmlns:xs="http://www.w3.org/2001/XMLSchema" '
        'xmlns:ows="http://www.opengis.net/ows/1.1" version="2.0.0">'
        '<ows:Exception exceptionCode="' + code + '">'
        '<ows:ExceptionText>' + escape(text, {"'": "&apos;"}) + '</ows:ExceptionText>'
        '</ows:Exception></ows:ExceptionReport>'
    )


def cast_error(cls):
    return (
        "java.lang.ClassCastException: class %s cannot be cast to class "
        "org.opengis.feature.type.AttributeDescriptor (%s is in module java.base of "
        "loader 'bootstrap'; org.opengis.feature.type.AttributeDescriptor is in unnamed "
        "module of loader org.eclipse.jetty.webapp.WebAppClassLoader @1d9b7cce)\n"
        "class %s cannot be cast to class org.opengis.feature.type.AttributeDescriptor "
        "(%s is in module java.base of loader 'bootstrap'; "
        "org.opengis.feature.type.AttributeDescriptor is in unnamed module of loader "
        "org.eclipse.jetty.webapp.WebAppClassLoader @1d9b7cce)" % (cls, cls, cls, cls)
    )


NEW_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.$]*)\.new\(\)$")
URL_RE = re.compile(r"^openStream\(java\.net\.URL\.new\('([^']+)'\)\)$")
EXEC_RE = re.compile(r"^exec\(java\.lang\.Runtime\.getRuntime\(\),")


def fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/xml"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            req = self.requestline
            self._send(200, "<html><body><pre>%s</pre></body></html>" % req, ct="text/html")
            return

        parsed = urlparse(self.path)
        if not parsed.path.startswith("/geoserver/"):
            self._send(404, "Not found", ct="text/plain")
            return
        params = {k.lower(): v[0] for k, v in parse_qs(parsed.query).items()}
        request_type = params.get("request", "")

        if request_type == "GetCapabilities":
            self._send(200, CAPS)
            return

        if request_type != "GetPropertyValue":
            self._send(200, "<html><title>GeoServer: Welcome</title></html>", ct="text/html")
            return

        type_names = params.get("typenames", "")
        if type_names != TYPENAME:
            ns = type_names.split(":")[0] if ":" in type_names else type_names
            self._send(400, exception_report(
                "InvalidParameterValue",
                "Could not locate {%s}%s" % (ns, type_names.split(":")[-1])))
            return

        ref = params.get("valuereference", "")
        if MODE in ("vuln", "vuln_blind"):
            if MODE == "vuln_blind":
                m = URL_RE.match(ref)
                if m:
                    threading.Thread(target=fetch, args=(m.group(1),), daemon=True).start()
                self._send(500, "<html><body>Internal Server Error</body></html>", ct="text/html")
                return
            m = NEW_RE.match(ref)
            if m:
                self._send(400, exception_report("NoApplicableCode", cast_error(m.group(1))))
                return
            m = URL_RE.match(ref)
            if m:
                threading.Thread(target=fetch, args=(m.group(1),), daemon=True).start()
                self._send(400, exception_report("NoApplicableCode", cast_error(
                    "sun.net.www.protocol.http.HttpURLConnection$HttpInputStream")))
                return
            if EXEC_RE.match(ref):
                self._send(400, exception_report("NoApplicableCode", cast_error("java.lang.ProcessImpl")))
                return
        if ref in ("name", "tiger:name"):
            self._send(200,
                       '<?xml version="1.0" encoding="UTF-8"?>'
                       '<wfs:ValueCollection xmlns:wfs="http://www.opengis.net/wfs/2.0" '
                       'numberMatched="unknown" numberReturned="1"><wfs:member>'
                       '<tiger:name xmlns:tiger="http://www.census.gov">museam</tiger:name>'
                       '</wfs:member></wfs:ValueCollection>')
            return
        self._send(400, exception_report("NoApplicableCode", "No such attribute: " + ref))

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
