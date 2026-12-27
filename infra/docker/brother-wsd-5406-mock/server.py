#!/usr/bin/env python3
"""Mock of a Brother printer web interface and web services (CVE-2024-51977, 51980, 51981).

MOCK_MODE (with MOCK_VULN=1): "" | events (standard delivery: reply and events sent to the address, line breaks encoded) |
other (another device that serves a page for every path). The serial number below is fake.
"""
import os
import re
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_VULN") == "1"
MODE = os.environ.get("MOCK_MODE", "")
CSV = ('"Node Name","Model Name","Location","IP Address","Serial No.","Main Firmware Version"\r\n'
       '"BRW000000000000","Brother MFC-L9570CDW","","192.0.2.10","E00000X0X000000","1.32"\r\n')
SUBS = {}


def send_raw(url, path):
    """Connect to the address and send a request line holding `path` as it is."""
    u = urlsplit(url)
    try:
        with socket.create_connection((u.hostname, u.port or 80), timeout=5) as s:
            s.sendall(f"POST {path} HTTP/1.1\r\nHost: {u.netloc}\r\nContent-Length: 0\r\n\r\n".encode())
            s.settimeout(2)
            while s.recv(4096):
                pass
    except (OSError, ValueError):
        pass


def unxml(text):
    return text.replace("&#xD;", "\r").replace("&#xA;", "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<title>Welcome</title>")
        if self.path == "/etc/mnt_info.csv" and VULN:
            return self._send(200, CSV, "text/comma-separated-values")
        if self.path == "/general/status.html":
            return self._send(200, "<html><title>Brother MFC-L9570CDW series</title></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        soap = "application/soap+xml"
        if self.path == "/StableWSDiscoveryEndpoint/schemas-xmlsoap-org_ws_2005_04_discovery":
            m = re.search(r"<wsa:ReplyTo><wsa:Address>(http://[^<]+)</wsa:Address>", req)
            if m and VULN and MODE == "":
                # The connection is opened and left silent; the POST comes back to the caller.
                u = urlsplit(m.group(1))
                try:
                    socket.create_connection((u.hostname, u.port or 80), timeout=5).close()
                except OSError:
                    return self._send(400, "<Fault>wsa:DestinationUnreachable</Fault>", soap)
                return self._send(202, f"POST {u.path} HTTP/1.1\r\nHost: {u.netloc}\r\n\r\n<Envelope/>", soap)
            if m and MODE == "events":
                send_raw(m.group(1), urlsplit(m.group(1)).path)
                return self._send(202, "", soap)
            return self._send(200, "<Envelope/>", soap)
        if self.path != "/WebServices/PrinterService":
            return self._send(404, "Not found")
        if "eventing/Subscribe</wsa:Action>" in req:
            m = re.search(r"<wse:NotifyTo><wsa:Address>(.*?)</wsa:Address>", req, re.S)
            sid = f"urn:uuid:00000000-0000-0000-0000-{len(SUBS):012d}"
            SUBS[sid] = unxml(m.group(1)) if m else ""
            return self._send(200, f"<wse:Identifier>{sid}</wse:Identifier>", soap)
        if "print/CreatePrintJob</wsa:Action>" in req:
            for url in SUBS.values():
                head = re.match(r"(http://[^/]+)(/.*)", url, re.S)
                if not head:
                    continue
                if VULN and MODE != "events":
                    send_raw(head.group(1), head.group(2))
                else:
                    send_raw(head.group(1), quote(head.group(2)))
            return self._send(200, "<wprt:JobId>7</wprt:JobId>", soap)
        if "eventing/Unsubscribe</wsa:Action>" in req:
            SUBS.clear()
        return self._send(200, "<Envelope/>", soap)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
