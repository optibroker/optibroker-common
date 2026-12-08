"""An audit record that cannot be delivered fails the request (1.6.0).

It used to be logged and swallowed, so a broken audit queue silently lost the
FCA record of every change made while it was down.
"""
import json
import logging
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, NoCredentialsError, ReadTimeoutError
from flask import Flask

from optibroker_common import audit as audit_module
from optibroker_common.audit import AuditLogger, is_transient
from optibroker_common.exceptions import AuditDeliveryError, ApplicationError, register_exception_handlers


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config["TESTING"] = True
    return app


@pytest.fixture(autouse=True)
def no_sleep():
    with patch.object(audit_module.time, "sleep") as sleep:
        yield sleep


def client_error(code, status=400):
    return ClientError({"Error": {"Code": code, "Message": "m"},
                        "ResponseMetadata": {"HTTPStatusCode": status}}, "SendMessage")


TRANSIENT = [
    EndpointConnectionError(endpoint_url="http://sqs"),
    ReadTimeoutError(endpoint_url="http://sqs"),
    client_error("ThrottlingException"),
    client_error("InternalError", 500),
    client_error("Whatever", 503),
    ConnectionError("reset"),
    TimeoutError("slow"),
]
PERMANENT = [
    client_error("AWS.SimpleQueueService.NonExistentQueue"),
    client_error("AccessDenied", 403),
    NoCredentialsError(),
    TypeError("Object of type X is not JSON serializable"),
    Exception("unknown"),
]


def log(app, audit, **kwargs):
    with app.test_request_context("/api/clients/1", method="PUT", json={"Forename": "Ann", "Email": "a@b.c"}):
        return audit.log("1", "client", "update", "client updated", "client-api", **kwargs)


class TestTransientClassification:
    @pytest.mark.parametrize("exc", TRANSIENT, ids=lambda e: type(e).__name__)
    def test_transient(self, exc):
        assert is_transient(exc)

    @pytest.mark.parametrize("exc", PERMANENT, ids=lambda e: type(e).__name__)
    def test_permanent(self, exc):
        assert not is_transient(exc)


class TestRetry:
    def test_a_transient_failure_is_retried_until_it_succeeds(self, app, no_sleep):
        sender = MagicMock()
        sender.send_message.side_effect = [EndpointConnectionError(endpoint_url="x"), None]
        event_id = log(app, AuditLogger(sender))

        assert sender.send_message.call_count == 2
        assert event_id == sender.send_message.call_args[0][0]["event_id"]
        # The same record (same event_id) each time, so a consumer can de-duplicate.
        first, second = (c[0][0] for c in sender.send_message.call_args_list)
        assert first["event_id"] == second["event_id"]

    def test_backoff_doubles(self, app, no_sleep):
        sender = MagicMock()
        sender.send_message.side_effect = TimeoutError("slow")
        with pytest.raises(AuditDeliveryError):
            log(app, AuditLogger(sender, max_attempts=4, backoff_seconds=0.5))
        assert [c.args[0] for c in no_sleep.call_args_list] == [0.5, 1.0, 2.0]

    def test_attempts_are_bounded(self, app):
        sender = MagicMock()
        sender.send_message.side_effect = client_error("ServiceUnavailable", 503)
        with pytest.raises(AuditDeliveryError):
            log(app, AuditLogger(sender))
        assert sender.send_message.call_count == 3

    def test_a_permanent_failure_is_not_retried(self, app, no_sleep):
        sender = MagicMock()
        sender.send_message.side_effect = client_error("AccessDenied", 403)
        with pytest.raises(AuditDeliveryError):
            log(app, AuditLogger(sender))
        assert sender.send_message.call_count == 1
        no_sleep.assert_not_called()

    def test_attempts_and_backoff_from_env(self, app, monkeypatch, no_sleep):
        monkeypatch.setenv("AUDIT_SEND_MAX_ATTEMPTS", "2")
        monkeypatch.setenv("AUDIT_SEND_BACKOFF_SECONDS", "0.05")
        sender = MagicMock()
        sender.send_message.side_effect = TimeoutError()
        with pytest.raises(AuditDeliveryError):
            log(app, AuditLogger(sender))
        assert sender.send_message.call_count == 2
        assert no_sleep.call_args.args[0] == 0.05


class TestFinalFailure:
    def test_raises_audit_delivery_error_with_the_event_id(self, app):
        sender = MagicMock()
        sender.send_message.side_effect = client_error("AccessDenied", 403)
        with pytest.raises(AuditDeliveryError) as exc:
            log(app, AuditLogger(sender))
        assert exc.value.event_id == sender.send_message.call_args[0][0]["event_id"]
        assert isinstance(exc.value, ApplicationError)
        assert exc.value.http_code == 503
        assert exc.value.code == "AUDIT_DELIVERY_FAILED"

    def test_the_record_is_logged_at_error_without_the_body_or_credentials(self, app, caplog):
        sender = MagicMock()
        sender.send_message.side_effect = client_error("AccessDenied", 403)
        with caplog.at_level(logging.ERROR, logger="optibroker_common.audit"), \
                app.test_request_context("/api/clients/1", method="PUT", json={"Forename": "Ann"},
                                         headers={"Authorization": "Bearer eyJsecret.token.here"}), \
                pytest.raises(AuditDeliveryError):
            AuditLogger(sender).log("1", "client", "update", "client updated", "client-api")

        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1
        text = errors[0].getMessage()
        assert "AUDIT RECORD NOT DELIVERED" in text
        record = json.loads(text.split("Record: ", 1)[1])
        assert record["object_id"] == "1"
        assert record["event"] == "client updated"
        assert record["route"] == "/api/clients/1"
        assert record["metadata"]["payload_keys"] == ["Forename"]
        assert "payload" not in record["metadata"]
        assert "Ann" not in text
        assert "eyJ" not in text

    def test_best_effort_logs_but_does_not_raise(self, app, caplog):
        sender = MagicMock()
        sender.send_message.side_effect = TimeoutError()
        with caplog.at_level(logging.ERROR, logger="optibroker_common.audit"):
            assert log(app, AuditLogger(sender), best_effort=True) is None
        assert "AUDIT RECORD NOT DELIVERED" in caplog.text

    def test_best_effort_is_keyword_only(self, app):
        sender = MagicMock()
        with app.test_request_context("/"), pytest.raises(TypeError):
            AuditLogger(sender).log("1", "client", "update", "e", "api", True)

    def test_success_returns_the_event_id(self, app):
        sender = MagicMock()
        assert log(app, AuditLogger(sender)) == sender.send_message.call_args[0][0]["event_id"]

    def test_a_route_that_audits_fails_with_503_when_the_record_is_lost(self, app):
        sender = MagicMock()
        sender.send_message.side_effect = client_error("AccessDenied", 403)
        audit = AuditLogger(sender)
        register_exception_handlers(app)

        @app.route("/change", methods=["POST"])
        def change():
            audit.log("1", "client", "update", "client updated", "client-api")
            return "ok"

        resp = app.test_client().post("/change", json={})
        assert resp.status_code == 503
        assert json.loads(resp.data)["error_code"] == "AUDIT_DELIVERY_FAILED"


class TestOutsideARequest:
    def test_a_background_job_can_still_audit(self):
        sender = MagicMock()
        AuditLogger(sender).log("1", "client", "update", "nightly purge", "client-api")
        message = sender.send_message.call_args[0][0]
        assert message["route"] is None
        assert message["metadata"]["payload"] == {}
        assert message["user_id"] is None
