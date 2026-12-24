#!/usr/bin/env python3
"""TVT NVMS-9000 control port mock (CVE-2024-14007), TCP 6036. NVMS_MODE=vuln|patched|other."""
import os
import socketserver

MODE = os.environ.get("NVMS_MODE", "patched")
CREDS = "YWRtaW46c2VjcmV0"  # base64("admin:secret"), must never reach a finding


def reply():
    if MODE == "vuln":
        xml = ('<?xml version="1.0" encoding="UTF-8"?><response><status>success</status><content>'
               "<productModel><![CDATA[TD-2708TS]]></productModel><softwareVersion><![CDATA[1.3.3.12345]]></softwareVersion>"
               "<sn>N000000000</sn></content></response>")
        return b"1111" + bytes(8) + ("AuthInfo: %s\r\n\r\n%s" % (CREDS, xml)).encode()
    if MODE == "other":
        return b"HTTP/1.0 400 Bad Request\r\n\r\n<response>unsupported</response>"
    return (b"1111" + bytes(8) +
            b'<?xml version="1.0" encoding="UTF-8"?><response><status>fail</status><errorCode>536870934</errorCode></response>')


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data = self.request.recv(4096)
        if data.startswith(b"1111") and b"queryBasicCfg" in data:
            self.request.sendall(reply())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 6036), Handler).serve_forever()
