#!/usr/bin/env python3
"""Apache Roller XML-RPC endpoint; replies captured from real 6.1.5 and 6.1.6 installs."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ROLLER_MODE", "patched")
NS = 'xmlns:ex="http://ws.apache.org/xmlrpc/namespaces/extensions"'


def fault(message, ns=""):
    return ('<?xml version="1.0" encoding="UTF-8"?><methodResponse%s><fault><value><struct><member><name>faultCode</name>'
            '<value><i4>0</i4></value></member><member><name>faultString</name><value>%s</value></member></struct>'
            '</value></fault></methodResponse>') % (ns, message)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/roller/roller-services/xmlrpc":
            return self._send(404, "Not found", "text/plain")
        ext = "<ex:serializable>" in data
        if MODE == "vuln":
            return self._send(200, fault("Failed to read result object: invalid type code: 00" if ext
                                         else "No such handler: noctis.probe", " " + NS))
        if MODE == "patched-enabled":
            return self._send(200, fault("The tag {http://ws.apache.org/xmlrpc/namespaces/extensions}serializable is "
                                         "invalid, if isEnabledForExtensions() == false." if ext
                                         else "No such handler: noctis.probe"))
        if MODE == "other":
            # A catch-all that echoes the request back must not be reported.
            return self._send(200, data)
        return self._send(404, "XML-RPC service is disabled", "text/plain;charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
