#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("OFBIZ_STORE_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        head = '<head><meta name="generator" content="Apache OFBiz - eCommerce"/></head>'
        descriptor = '<?xml version="1.0"?>\n<web-app version="4.0">\n<display-name>Apache OFBiz - demostore</display-name>\n</web-app>\n'
        if MODE == "nostore" and u.path.startswith("/ecommerce"):
            self._send(404, "Not found")
        elif u.path == "/ecommerce/control/main":
            self._send(200, head + '<a href="/ecommerce/best-sell-2-BEST-SELL-1-c" class="x">Best</a>'
                       '<a href="/ecommerce/tiny-gismo-GZ-1000-p">Gismo</a>')
        elif u.path == "/ecommerce/best-sell-2-BEST-SELL-1-c":
            size = unquote(q.get("viewSize", [""])[0])
            if MODE == "catchall":
                self._send(200, descriptor, "application/xml")
            elif MODE == "vuln" and size.startswith("x/../../../"):
                if size.endswith("WEB-INF/web.xml"):
                    self._send(200, descriptor, "application/xml")
                else:
                    self._send(404, "Not found")
            else:
                self._send(200, head + "<p>Best sell</p>")
        elif u.path == "/ecommerce/control/ViewForumMessage":
            page = head + '<span class="blogheader">Full message:</span>'
            if MODE == "vuln":
                page += '<div class="blogcontentwrapper"><title>500 Internal error</title></div>'
            else:
                page += '<span class="blogheader">No Records Found</span>'
            self._send(200, page)
        elif u.path in ("/ordermgr/control/main", "/webtools/control/main"):
            release = "24.09.08" if MODE in ("vuln", "nostore") else "24.09.09"
            self._send(200, '<div id="footer"><span>Powered by\n<a href="http://ofbiz.apache.org" target="_blank">'
                       f'Apache OFBiz.</a> Release\n{release}. \nrevision: 0. </span></div>')
        else:
            self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
