#!/usr/bin/env python3
"""Check Point CPM SOAP service (TCP 19009) as seen by the CVE-2026-93616 patch-state probe.

CPM_MODE: vuln (dispatches any targetVersion), patched (validation fault), legacy (pre-R81.10 build: refuses the
new parameters while unmarshalling, dispatches the old shape), other (an unrelated SOAP server),
split (patched build whose reply stalls in the middle of the validation message),
legacy_refused (refuses both parameter shapes while unmarshalling).
"""
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CPM_MODE", "patched")
METHOD = "UpgradeSvcRemote.loginAsApplicationReadOnlyPublicSession"


def fault(text):
    return ('<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault>'
            '<faultcode>soap:Server</faultcode><faultstring>' + text + '</faultstring><detail>'
            '<ns1:generalRemoteFaultException xmlns:ns1="http://www.checkpoint.com/DleWebService"/></detail></soap:Fault></soap:Body></soap:Envelope>')


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if MODE == "split" and b"illegal characters" in body:
            cut = body.index(b"illegal characters")
            self.wfile.write(body[:cut])
            self.wfile.flush()
            time.sleep(2)
            body = body[cut:]
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if self.path != "/cpmws/UpgradeSvcRemote":
            return self._send(404, "Not Found")
        if MODE == "other":
            return self._send(500, "<soap:Envelope><soap:Body><soap:Fault><faultstring>No such service</faultstring></soap:Fault></soap:Body></soap:Envelope>")
        new_shape = "<targetVersion>" in body
        if MODE in ("patched", "split") and new_shape:
            return self._send(500, fault(METHOD + ": targetVersion contains illegal characters"))
        if MODE == "legacy_refused" or (MODE == "legacy" and new_shape):
            return self._send(500, fault(METHOD + ": unexpected element at com.sun.xml.bind.v2.runtime.unmarshaller.UnmarshallerImpl.handleStreamException"))
        self._send(500, fault(METHOD + ": java.lang.NullPointerException"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
