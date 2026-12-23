#!/usr/bin/env python3
"""NI gRPC Device Server mock (CVE-2026-9142), gRPC on port 80.

NIGRPC_MODE
  vuln      cleartext, IsReservedByClient answers without credentials
  patched   the listener requires TLS
  auth      cleartext, every call is refused as unauthenticated
  other     another gRPC server: the service is not implemented
  catchall  answers every method name with an empty message
"""
import os
import subprocess
from concurrent import futures

import grpc

MODE = os.environ.get("NIGRPC_MODE", "patched")
SERVICE = "nidevice_grpc.SessionUtilities"


def empty(request, context):
    return b""


def refuse(request, context):
    context.abort(grpc.StatusCode.UNAUTHENTICATED, "credentials required")


class Any(grpc.GenericRpcHandler):
    def service(self, details):
        if MODE == "other":
            return None
        if MODE == "auth":
            return grpc.unary_unary_rpc_method_handler(refuse)
        if MODE == "catchall" or details.method == f"/{SERVICE}/IsReservedByClient":
            return grpc.unary_unary_rpc_method_handler(empty)
        return None


def credentials():
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=ni-mock",
                    "-keyout", "/tmp/key.pem", "-out", "/tmp/cert.pem"], check=True, capture_output=True)
    with open("/tmp/key.pem", "rb") as key, open("/tmp/cert.pem", "rb") as cert:
        return grpc.ssl_server_credentials([(key.read(), cert.read())])


if __name__ == "__main__":
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    server.add_generic_rpc_handlers((Any(),))
    if MODE == "patched":
        server.add_secure_port("0.0.0.0:80", credentials())
    else:
        server.add_insecure_port("0.0.0.0:80")
    server.start()
    server.wait_for_termination()
