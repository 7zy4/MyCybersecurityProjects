import base64
import errno
import json
import socket
import struct
import time

MAX_REQUEST = 24 * 1024 * 1024
MAX_RESPONSE = 48 * 1024 * 1024
# The service's answer when every place in its queue is taken (scripts/run_analysis_service.py): nothing was run.
BUSY = "ISOLATED_ANALYSIS_BUSY"


class AnalysisUnavailableError(ConnectionError):
    pass


class IncompleteMessageError(ValueError):
    pass


def _exact(stream, size):
    parts = bytearray()
    while len(parts) < size:
        chunk = stream.recv(min(65536, size - len(parts)))
        if not chunk:
            raise IncompleteMessageError("Incomplete analysis message")
        parts.extend(chunk)
    return bytes(parts)


def receive_size(stream, maximum):
    """The length a message announces in its first four bytes, refused beyond the maximum. The analysis service reads it
    on its accept thread and leaves a large body in the socket until the job thread takes the request."""
    size = struct.unpack("!I", _exact(stream, 4))[0]
    if not 1 <= size <= maximum:
        raise ValueError("Analysis message exceeds limit")
    return size


def receive_body(stream, size):
    return json.loads(_exact(stream, size))


def receive(stream, maximum):
    return receive_body(stream, receive_size(stream, maximum))


def send(stream, payload, maximum):
    encoded = json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()
    if len(encoded) > maximum:
        raise ValueError("Analysis message exceeds limit")
    stream.sendall(struct.pack("!I", len(encoded)) + encoded)


AF_UNIX = getattr(socket, "AF_UNIX", 1)


def ping(path, timeout=4.0):
    """Ask the isolated service for its version without giving it work; None when it does not answer in time.

    The service answers a ping on its accept thread, also while a job runs; it stays silent only when the running job has
    overrun its budget, so a stuck service reads as down.
    """
    try:
        with socket.socket(AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(timeout)
            stream.connect(path)
            send(stream, {"operation": "ping", "payload": {}}, MAX_REQUEST)
            result = receive(stream, MAX_RESPONSE)
    except (OSError, ValueError):
        return None
    if isinstance(result, dict) and set(result) == {"version"} and isinstance(result["version"], str):
        return result["version"]
    return None


def remote_artifacts(path, payload, operation, formats, timeout):
    try:
        for delay in (0.1, 0.2, 0.4, None):
            with socket.socket(AF_UNIX, socket.SOCK_STREAM) as stream:
                stream.settimeout(timeout + 5)
                try:
                    stream.connect(path)
                except (ConnectionRefusedError, FileNotFoundError):
                    if delay is None:
                        raise
                else:
                    # Never replay work after a request may have reached the service.
                    send(stream, {"operation": operation, "payload": payload}, MAX_REQUEST)
                    result = receive(stream, MAX_RESPONSE)
                    break
            if delay is not None:
                time.sleep(delay)
    except (OSError, IncompleteMessageError) as exc:
        reason = {
            errno.ENOENT: "socket missing; start the isolated analysis service",
            errno.ECONNREFUSED: "service not accepting connections",
            errno.EACCES: "socket permission denied; verify service UID/GID and socket mode",
            errno.EPERM: "socket access denied by operating-system policy",
            errno.EROFS: "read-only filesystem rejected the operation",
        }.get(getattr(exc, "errno", 0) or 0, "connection interrupted or timed out")
        raise AnalysisUnavailableError(f"Isolated analysis transport is temporarily unavailable: {reason}") from exc
    if result == {"error": BUSY}:
        # Nothing ran; the callers treat this as temporary and the job is tried again later, never resent here.
        raise AnalysisUnavailableError("Isolated analysis transport is temporarily unavailable: the analysis service is busy; try again")
    if not isinstance(result, dict) or set(result) != {"files"} or not isinstance(result["files"], dict) or set(result["files"]) != set(formats):
        raise ValueError("Isolated analysis service failed")
    files = {kind: base64.b64decode(value, validate=True) for kind, value in result["files"].items()}
    if any(len(content) > 20 * 1024 * 1024 for content in files.values()):
        raise ValueError("Analysis artifact exceeds limit")
    return files
