"""Versioned JSON Lines lifecycle events for journald and other consumers."""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import json
import re
import sys
import time
import uuid


_active_logger: ContextVar["EventLogger | None"] = ContextVar("active_event_logger", default=None)
_SAFE_RUN_ID = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")


class EventLogger:
    def __init__(self, run_id: str | None = None):
        if run_id is not None and not _SAFE_RUN_ID.fullmatch(run_id):
            raise ValueError("run_id must contain only letters, digits, dot, underscore or hyphen")
        self.run_id = run_id or str(uuid.uuid4())
        self._finished = False
        self.started = time.monotonic()

    def emit(
        self,
        event: str,
        outcome: str,
        message: str,
        *,
        severity: str = "info",
        request_id: str | None = None,
        name: str | None = None,
        duration_ms: int | None = None,
        reason: str | None = None,
        exit_status: int | None = None,
    ) -> None:
        record = {
            "schema_version": 1,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "severity": severity,
            "event": event,
            "outcome": outcome,
            "run_id": self.run_id,
            "message": _safe_value(message, 256),
        }
        if request_id is not None:
            record["request_id"] = _safe_value(request_id, 128)
        if name is not None:
            record["name"] = _safe_value(name, 253)
        if duration_ms is not None:
            record["duration_ms"] = max(0, duration_ms)
        if reason is not None:
            record["reason"] = _safe_value(reason, 128)
        if exit_status is not None:
            record["exit_status"] = exit_status
        sys.stderr.write(json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n")
        sys.stderr.flush()

    def finish(
        self,
        outcome: str,
        *,
        reason: str | None = None,
        exit_status: int | None = None,
    ) -> None:
        if not self._finished:
            severity = "error" if outcome == "failure" else "info"
            self.emit(
                "cli.operation.completed",
                outcome,
                "Command completed",
                severity=severity,
                reason=reason,
                exit_status=exit_status,
                duration_ms=int((time.monotonic() - self.started) * 1000),
            )
            self._finished = True


@contextmanager
def event_scope(command: str, run_id: str | None = None):
    logger = EventLogger(run_id)
    token = _active_logger.set(logger)
    logger.emit(f"cli.{command}.started", "started", "Command started")
    try:
        yield logger
    except BaseException as exc:
        status = exc.code if isinstance(exc, SystemExit) and isinstance(exc.code, int) else 1
        logger.finish("failure", reason=type(exc).__name__, exit_status=status)
        raise
    else:
        logger.finish("success", exit_status=0)
    finally:
        _active_logger.reset(token)


def emit_event(
    event: str,
    outcome: str,
    message: str,
    *,
    severity: str = "info",
    request_id: str | None = None,
    name: str | None = None,
    duration_ms: int | None = None,
    reason: str | None = None,
    exit_status: int | None = None,
) -> None:
    logger = _active_logger.get()
    if logger is not None:
        logger.emit(
            event,
            outcome,
            message,
            severity=severity,
            request_id=request_id,
            name=name,
            duration_ms=duration_ms,
            reason=reason,
            exit_status=exit_status,
        )


@contextmanager
def event_step(
    event: str,
    message: str,
    *,
    request_id: str | None = None,
    name: str | None = None,
):
    started = time.monotonic()
    emit_event(f"{event}.started", "started", message, request_id=request_id, name=name)
    try:
        yield
    except Exception as exc:
        elapsed = int((time.monotonic() - started) * 1000)
        emit_event(
            f"{event}.completed",
            "failure",
            message,
            severity="error",
            request_id=request_id,
            name=name,
            duration_ms=elapsed,
            reason=type(exc).__name__,
            exit_status=1,
        )
        raise
    else:
        elapsed = int((time.monotonic() - started) * 1000)
        emit_event(
            f"{event}.completed",
            "success",
            message,
            request_id=request_id,
            name=name,
            duration_ms=elapsed,
            exit_status=0,
        )


def _safe_value(value: str, maximum: int) -> str:
    sanitized = "".join(character if character.isprintable() else " " for character in str(value))
    return sanitized[:maximum]
