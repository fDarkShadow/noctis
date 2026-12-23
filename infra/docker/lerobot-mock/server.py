#!/usr/bin/env python3
"""LeRobot policy server gRPC mock on port 80 (h2c).

vuln    : SendPolicyInstructions "unpickles" the probe's arithmetic expression and returns the ValueError like
          the real server does (nothing is deserialized here, the expression is only parsed).
patched : the call is refused without evaluating anything.
other   : a gRPC server that does not have the LeRobot service (UNIMPLEMENTED).
"""
import os
import re
from concurrent import futures

import grpc

MODE = os.environ.get("LEROBOT_MODE", "patched")
EXPR = re.compile(rb"eval\n\(Vint\('NOCTIS%d'%\((\d+)\*(\d+)\)\)\ntR\.$")


def send_policy_instructions(request, context):
    m = EXPR.search(request)
    if MODE == "vuln" and m:
        value = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        context.abort(grpc.StatusCode.UNKNOWN,
                      "Exception calling application: invalid literal for int() with base 10: '%s'" % value)
    context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Invalid policy specs")


def main():
    server = grpc.server(futures.ThreadPoolExecutor(4))
    if MODE != "other":
        server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
            "transport.AsyncInference",
            {"SendPolicyInstructions": grpc.unary_unary_rpc_method_handler(send_policy_instructions)}),))
    server.add_insecure_port("0.0.0.0:80")
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    main()
