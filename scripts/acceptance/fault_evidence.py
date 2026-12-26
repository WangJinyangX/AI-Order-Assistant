"""Match one isolated Agent's upstream requests to its injected fault."""


def provider_hits(logs, request_id, mode):
    import json

    events = (json.loads(line) for line in logs.splitlines())
    modes = [event["mode"] for event in events if event["requestId"] == request_id]
    if not modes or set(modes) != {mode}:
        raise AssertionError(f"Expected {mode} for {request_id}, observed {modes}")
    return len(modes)
