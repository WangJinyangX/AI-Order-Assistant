"""Isolated acceptance entry point: discard one acknowledged Java cart reply.

Never imported by the production Agent. Only the response leg is faulted; the
request goes through the normal Java handler and database transaction.
"""
import os
from threading import Lock

import httpx
import uvicorn

from app.gateway import java_client


def main():
    if (os.environ.get("CART_ACK_LOSS_FIXTURE") != "isolated-synthetic-only"
            or os.environ.get("LLM_BASE_URL") != "http://model-fixture:8801/v1"
            or os.environ.get("JAVA_BASE_URL") != "http://gateway:9090"):
        raise RuntimeError("Requires the isolated cart and model fixtures")
    client = java_client._http_client()
    send = client.request
    lock = Lock()
    committed = False

    def request(method, url, **kwargs):
        nonlocal committed
        if not (method == "POST" and str(url) == "http://gateway:9090/campus-assistant/prepare-cart"):
            return send(method, url, **kwargs)
        response = send(method, url, **kwargs)
        if not response.is_success or response.json().get("code") != 1:
            return response
        # Normal Java controller has returned AFTER its transactional service.
        with lock:
            duplicate = committed
            committed = True
        print("cart-loss-fixture: acknowledged write", flush=True)
        if duplicate:
            return response  # allow regressions to surface in the trace/version checks
        outgoing = response.request
        response.close()
        raise httpx.ReadError("isolated fixture discarded committed reply", request=outgoing)

    client.request = request
    uvicorn.run("app.main:app", host="0.0.0.0", port=8800, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
