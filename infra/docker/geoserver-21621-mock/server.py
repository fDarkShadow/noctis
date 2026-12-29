#!/usr/bin/env python3
"""GeoServer WMS/WFS mock for CVE-2025-21621 (unescaped GetFeatureInfo HTML output).

GEO_MODE    vuln      2.24.4 with WPS: the attribute computed by the SLD_BODY transformation is written raw
            patched   2.25.0: the same value is HTML-escaped
            nowps     no WPS extension: the transformation function is unknown
            echo      not GeoServer: quotes the raw request line
GEO_ROOT    "1": the services answer at the web root instead of /geoserver
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve
from html import escape, unescape
import re

MODE = os.environ.get("GEO_MODE", "patched")
ROOT = "" if os.environ.get("GEO_ROOT") == "1" else "/geoserver"
# a raster layer comes first, as on the sample data: it has no feature type
CAPS = ('<WMT_MS_Capabilities version="1.1.1"><Capability><Layer>'
        '<Layer queryable="1"><Name>nurc:dem</Name><LatLonBoundingBox minx="6.3" miny="36.4" maxx="18.6" maxy="47.0"/></Layer>'
        '<Layer queryable="1" opaque="0"><Name>topp:states</Name>'
        '<LatLonBoundingBox minx="-124.73" miny="24.95" maxx="-66.96" maxy="49.37"/></Layer>'
        '</Layer></Capability></WMT_MS_Capabilities>')
SCHEMA = ('<xsd:schema><xsd:element maxOccurs="1" minOccurs="0" name="the_geom" nillable="true" '
          'type="gml:MultiSurfacePropertyType"/><xsd:element name="STATE_NAME" type="xsd:string"/></xsd:schema>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, '<table class="featureInfo">%s</table>' % self.requestline, "text/html")
        q = {k.lower(): v[0] for k, v in parse_qs(url.query).items()}
        req = q.get("request")
        if url.path == ROOT + "/wms" and req == "GetCapabilities":
            return self._send(200, CAPS)
        if url.path == ROOT + "/wfs" and req == "DescribeFeatureType":
            if q.get("typename") == "topp:states":
                return self._send(200, SCHEMA)
            return self._send(200, "<ServiceExceptionReport>Could not find type</ServiceExceptionReport>")
        if url.path == ROOT + "/wms" and req == "GetFeatureInfo" and q.get("layers") == "topp:states":
            if MODE == "nowps":
                return self._send(200, "<ServiceExceptionReport>Unable to find function vec:Transform"
                                       "</ServiceExceptionReport>")
            m = re.search(r"the_geom=the_geom;noctis='([^']*)'", q.get("sld_body", ""))
            if m:
                value = unescape(m.group(1))
                if MODE != "vuln":
                    value = escape(value)
                return self._send(200, '<html><table class="featureInfo"><tr><th>noctis</th></tr><tr><td>%s</td>'
                                       '</tr></table></html>' % value, "text/html;charset=UTF-8")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
