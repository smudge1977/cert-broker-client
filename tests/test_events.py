import json
import sys

import pytest

from cert_broker_client.deploy import _run
from cert_broker_client.events import emit_event, event_scope


def test_events_are_single_line_json_with_correlation_and_sanitized_values(capsys):
    with event_scope("renew", "run-123"):
        emit_event(
            "renewal.certificate.completed",
            "renewed",
            "Renewed\ncertificate",
            request_id="req-1",
            name="site.example.com\nforged=true",
        )

    lines = capsys.readouterr().err.splitlines()
    records = [json.loads(line) for line in lines]
    assert all(record["schema_version"] == 1 for record in records)
    assert all(record["run_id"] == "run-123" for record in records)
    assert records[1]["message"] == "Renewed certificate"
    assert records[1]["name"] == "site.example.com forged=true"
    assert records[-1]["outcome"] == "success"


def test_event_scope_reports_failed_operation(capsys):
    with pytest.raises(RuntimeError):
        with event_scope("request", "run-failed"):
            raise RuntimeError("internal detail")

    records = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert records[-1]["outcome"] == "failure"
    assert records[-1]["exit_status"] == 1
    assert records[-1]["reason"] == "RuntimeError"
    assert "internal detail" not in "\n".join(record["message"] for record in records)


def test_event_scope_rejects_unsafe_run_id():
    with pytest.raises(ValueError, match="run_id"):
        with event_scope("request", "line\ninjection"):
            pass


def test_subprocess_output_cannot_break_event_stream(capsys):
    with event_scope("deploy-nginx", "run-subprocess"):
        _run(
            [sys.executable, "-c", "print('PRIVATE KEY MATERIAL')"],
            "nginx command completed",
        )

    captured = capsys.readouterr()
    assert captured.out == ""
    records = [json.loads(line) for line in captured.err.splitlines()]
    assert all(record["run_id"] == "run-subprocess" for record in records)
    assert "PRIVATE KEY MATERIAL" not in captured.err
