#!/usr/bin/env python3
"""Gateway Exchange Protocol data publisher (framing and codes from the GSF TimeSeries DataPublisher source).

GEP_MODE: vuln (no authentication) | patched (authentication required)
GEP_PORT: listening port (default 6165)
"""
import os
import socketserver
import struct

MARKER = b"\xaa\xbb\xcc\xdd"
VULN = os.environ.get("GEP_MODE", "patched") == "vuln"


def response(code, command, data):
    body = bytes([code, command]) + struct.pack(">I", len(data)) + data
    return MARKER + struct.pack("<I", len(body)) + body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        frame = self.request.recv(4096)
        if len(frame) < 9 or frame[:4] != MARKER or frame[8] != 0x01:
            return
        if VULN:
            # stands for the .NET binary DataSet: its XML schema names the tables
            data = b"\x00\x01\x00\x00\x00<xs:element name=\"DeviceDetail\"/><xs:element name=\"MeasurementDetail\"/>"
            self.request.sendall(response(0x80, 0x01, data))
        else:
            message = "Subscriber not authenticated - MetaDataRefresh request denied."
            self.request.sendall(response(0x81, 0x01, message.encode("utf-16-le")))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(port=int(os.environ.get("GEP_PORT", "6165"))):
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
