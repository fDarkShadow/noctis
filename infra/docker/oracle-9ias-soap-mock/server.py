#!/usr/bin/env python3
"""Oracle 9iAS SOAP router mock (CVE-2001-1371).

SOAP_MODE=vuln     the service manager (urn:soap-service-manager) is deployed
                   as a SOAP service (autoDeploy=true, the 1.0.2.2 default):
                   its "list" call answers with the deployed service ids.
SOAP_MODE=patched  autoDeploy=false: the router stays, but a call to the
                   manager gets a SOAP fault (unknown service).
SOAP_MODE=echo     a router that reflects the request body in a 200 reply
                   (false-positive control).
SOAP_ADMIN_ONLY=1  (with vuln) only the admin router path answers the
                   manager; the public router faults.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SOAP_MODE", "patched")
ADMIN_ONLY = os.environ.get("SOAP_ADMIN_ONLY", "") == "1"
PUBLIC = "/soap/servlet/soaprouter"
ADMIN = "/soap/admin/servlet/soaprouter"

GET_PAGE = (
    "<html><head><title>Oracle SOAP Server</title></head><body>"
    "<h1>Oracle SOAP Server</h1>"
    "<p>Sorry, I don't speak via HTTP GET- you have to use HTTP POST to talk to me.</p>"
    "</body></html>"
)

ENV_OPEN = (
    "<?xml version='1.0' encoding='UTF-8'?>"
    "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\" "
    "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
    "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\"><SOAP-ENV:Body>"
)
ENV_CLOSE = "</SOAP-ENV:Body></SOAP-ENV:Envelope>"

SERVICES = ["urn:soap-service-manager", "urn:soap-provider-manager",
            "urn:oracle-soap-samples-stockquote", "urn:oracle-soap-samples-addressbook"]

LIST_RESPONSE = (
    ENV_OPEN
    + "<ns1:listResponse xmlns:ns1=\"urn:soap-service-manager\" "
    "SOAP-ENV:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
    "<return xmlns:ns2=\"http://schemas.xmlsoap.org/soap/encoding/\" xsi:type=\"ns2:Array\" "
    "ns2:arrayType=\"xsd:string[%d]\">" % len(SERVICES)
    + "".join("<item xsi:type=\"xsd:string\">%s</item>" % s for s in SERVICES)
    + "</return></ns1:listResponse>" + ENV_CLOSE
)

FAULT = (
    ENV_OPEN
    + "<SOAP-ENV:Fault><faultcode>SOAP-ENV:Server.BadTargetObjectURI</faultcode>"
    "<faultstring>Unable to determine object id from call: is the method element namespaced?"
    " Service 'urn:soap-service-manager' is unknown</faultstring>"
    "<faultactor>/soap/servlet/soaprouter</faultactor></SOAP-ENV:Fault>"
    + ENV_CLOSE
)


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

    def _route(self):
        return self.path.split("?", 1)[0]

    def do_GET(self):
        if self._route() in (PUBLIC, ADMIN):
            self._send(200, GET_PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if path not in (PUBLIC, ADMIN):
            self._send(404, "Not found")
            return
        if MODE == "echo":
            self._send(200, body, "text/xml; charset=utf-8")
            return
        manager_list = "urn:soap-service-manager" in body and ":list " in body.replace(">", " ")
        exposed = MODE == "vuln" and (path == ADMIN if ADMIN_ONLY else True)
        if manager_list and exposed:
            self._send(200, LIST_RESPONSE, "text/xml; charset=utf-8")
        else:
            self._send(500, FAULT, "text/xml; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
