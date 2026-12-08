import json
import logging
import os
import time
import uuid
from datetime import datetime

from flask import g, has_request_context, request

from optibroker_common.authentication import get_impersonation_context
from optibroker_common.exceptions import AuditDeliveryError

logger = logging.getLogger(__name__)


def audit_actor(current_user):
    """Attribution for DB audit rows written from a ``current_user`` dict.

    Returns ``(user, impersonation_note)``:

    * ``user`` is the real human accountable for the action -- the real actor
      behind any impersonation, falling back to the caller for normal requests
      (and to ``"unknown"`` if neither is present). Attributing to the real
      actor means impersonation can never hide who actually acted.
    * ``impersonation_note`` names the impersonated subject when the request is
      impersonated (e.g. ``"acting as <subject>"``) so the trail reads
      "Sarah did this while acting as Steve"; it is ``None`` otherwise.

    Safe to call before services adopt the actor-aware token claims: without
    ``real_actor_id``/``is_impersonating`` it behaves exactly as attributing to
    the caller with no note.
    """
    real_actor = (current_user.get("real_actor_id")
                  or current_user.get("user_id")
                  or current_user.get("user", "unknown"))
    if current_user.get("is_impersonating"):
        subject = current_user.get("user_id") or current_user.get("user")
        return real_actor, f"acting as {subject}"
    return real_actor, None


_NO_IDENTITY = {"auth_method": None, "user_id": None, "realm": None, "name": None}


def _verified_identity():
    """Who the request was authenticated as, or None outside a route the
    ``get_current_user`` decorator guarded.

    Read from the ``current_user`` the decorator verified, never from the
    request's credentials: a service's credential is its secret key itself,
    which never expires.
    """
    current_user = getattr(g, "optibroker_current_user", None) if has_request_context() else None
    if not isinstance(current_user, dict):
        return None
    if current_user.get("auth_method") == "secret_key":
        return {
            "auth_method": "secret_key",
            "user_id": current_user.get("user"),
            "realm": current_user.get("realm"),
            "name": None,
            "is_impersonating": False,
            "real_actor_id": None,
        }
    return {
        "auth_method": "bearer",
        "user_id": current_user.get("user_id"),
        "realm": current_user.get("realm"),
        "name": current_user.get("name"),
        "is_impersonating": bool(current_user.get("is_impersonating")),
        "real_actor_id": current_user.get("real_actor_id"),
    }


AUDIT_MAX_ATTEMPTS_ENV = "AUDIT_SEND_MAX_ATTEMPTS"
AUDIT_BACKOFF_ENV = "AUDIT_SEND_BACKOFF_SECONDS"
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_BACKOFF_SECONDS = 0.2

# ClientError codes worth another attempt; anything else from SQS (no such
# queue, access denied, bad request) will fail the same way every time.
_RETRYABLE_ERROR_CODES = frozenset({
    "Throttling", "ThrottlingException", "ThrottledException", "RequestThrottled",
    "RequestThrottledException", "TooManyRequestsException", "ProvisionedThroughputExceededException",
    "RequestLimitExceeded", "SlowDown", "RequestTimeout", "RequestTimeoutException",
    "InternalError", "InternalFailure", "ServiceUnavailable", "KMS.ThrottlingException",
})


def is_transient(exc):
    """Whether a failed send might succeed if tried again."""
    try:
        from botocore import exceptions as boto_exc
    except ImportError:  # pragma: no cover -- boto3 is a dependency
        boto_exc = None

    if boto_exc is not None:
        if isinstance(exc, boto_exc.ClientError):
            error = exc.response.get("Error", {}) if isinstance(exc.response, dict) else {}
            status = (exc.response.get("ResponseMetadata", {}) or {}).get("HTTPStatusCode", 0) \
                if isinstance(exc.response, dict) else 0
            return error.get("Code") in _RETRYABLE_ERROR_CODES or (status or 0) >= 500
        # Connection refused/reset, DNS, connect and read timeouts.
        if isinstance(exc, (boto_exc.ConnectionError, boto_exc.HTTPClientError)):
            return True
    return isinstance(exc, (ConnectionError, TimeoutError))


def _env_number(name, default, cast):
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = cast(raw)
    except ValueError:
        logger.warning("Ignoring %s=%r: not a number; using %s", name, raw, default)
        return default
    return value


def _loggable(message):
    """The record as it goes to the ERROR log when it could not be delivered:
    everything but the request body, which may hold personal data that has no
    place in application logs. Its keys are kept, to show what was sent. The
    message holds no credentials (OB-509)."""
    record = dict(message)
    metadata = dict(record.get("metadata") or {})
    payload = metadata.pop("payload", None)
    metadata["payload_keys"] = sorted(payload) if isinstance(payload, dict) else None
    record["metadata"] = metadata
    return record


class AuditLogger:
    def __init__(self, sender, max_attempts=None, backoff_seconds=None):
        """
        Audit logger with dependency injection for the SQS sender.

        Args:
            sender: An object with a send_message(dict) method (e.g. AuditSqsSender).
            max_attempts: Sends tried per record, transient failures only.
                Defaults to AUDIT_SEND_MAX_ATTEMPTS, or 3.
            backoff_seconds: Wait before the first retry, doubled for each
                further one. Defaults to AUDIT_SEND_BACKOFF_SECONDS, or 0.2.
        """
        self.sender = sender
        self.max_attempts = max(1, int(max_attempts if max_attempts is not None
                                       else _env_number(AUDIT_MAX_ATTEMPTS_ENV, DEFAULT_MAX_ATTEMPTS, int)))
        self.backoff_seconds = max(0.0, float(backoff_seconds if backoff_seconds is not None
                                              else _env_number(AUDIT_BACKOFF_ENV, DEFAULT_BACKOFF_SECONDS, float)))

    def log(self, object_id: str, object_type: str, action_type: str, event: str, api_name: str,
            *, best_effort: bool = False):
        """
        Log an audit event by sending it to the audit SQS queue.

        A transient failure is retried (max_attempts, with exponential backoff).
        If the record still cannot be delivered it is written to the ERROR log
        and AuditDeliveryError is raised, so the request fails rather than
        carrying on with no record of what it did. Until 1.6.0 every failure
        was logged and swallowed.

        Args:
            object_id: ID of the object being acted upon.
            object_type: Type of the object (e.g. 'payment', 'client').
            action_type: Type of action (e.g. 'create', 'update', 'delete').
            event: Description of the event.
            api_name: Name of the API that generated the event.
            best_effort: Keyword only. True for a caller whose record is not
                required -- the failure is still logged at ERROR, but nothing
                is raised and None is returned.

        Returns:
            The record's event_id, or None if best_effort and it was not delivered.
        """
        try:
            message = self._build_message(object_id, object_type, action_type, event, api_name)
        except Exception as e:  # noqa: BLE001
            logger.exception("AUDIT RECORD NOT CREATED: object_type=%s object_id=%s action_type=%s "
                             "event=%s api=%s: %s", object_type, object_id, action_type, event, api_name, e)
            if best_effort:
                return None
            raise AuditDeliveryError() from e

        attempts = 0
        while True:
            attempts += 1
            try:
                self.sender.send_message(message)
                return message["event_id"]
            except Exception as e:  # noqa: BLE001
                if attempts < self.max_attempts and is_transient(e):
                    delay = self.backoff_seconds * (2 ** (attempts - 1))
                    logger.warning("Audit send attempt %d/%d failed (%s: %s); retrying in %.2fs",
                                   attempts, self.max_attempts, type(e).__name__, e, delay)
                    time.sleep(delay)
                    continue
                logger.error("AUDIT RECORD NOT DELIVERED after %d attempt(s) (%s: %s). Record: %s",
                             attempts, type(e).__name__, e,
                             json.dumps(_loggable(message), default=str, sort_keys=True))
                if best_effort:
                    return None
                raise AuditDeliveryError(event_id=message["event_id"]) from e

    def _build_message(self, object_id, object_type, action_type, event, api_name):
        # Outside a request (a background job) there is no route, caller or
        # body, but the record is still worth sending.
        in_request = has_request_context()
        payload = (request.get_json(silent=True) or {}) if in_request else {}

        # Who acted. The message used to carry the raw Authorization header
        # as "jwt": a user's bearer token, or for a service call the whole
        # "SecretKey <key>". Nothing from that header is sent now (OB-509).
        verified = _verified_identity()
        identity = verified or _NO_IDENTITY

        # The real actor behind any impersonation, so the audit trail can
        # record "Steve did this while acting as Sarah". For ordinary
        # requests is_impersonating is False and real_actor_id is the caller.
        if verified is not None:
            impersonation = {
                "is_impersonating": verified["is_impersonating"],
                "real_actor_id": verified["real_actor_id"] or verified["user_id"],
                "impersonated_user_id": verified["user_id"] if verified["is_impersonating"] else None,
            }
        else:
            # Verified there, or empty: never read from unverified credentials.
            impersonation = get_impersonation_context()

        return {
            "event_id": str(uuid.uuid4()),
            "auth_method": identity["auth_method"],
            "user_id": identity["user_id"],
            "realm": identity["realm"],
            "name": identity["name"],
            "object_id": object_id,
            "object_type": object_type,
            "action_type": action_type,
            "event": event,
            "timestamp": datetime.utcnow().isoformat(),
            "is_impersonating": impersonation["is_impersonating"],
            "real_actor_id": impersonation["real_actor_id"],
            "impersonated_user_id": impersonation["impersonated_user_id"],
            "metadata": {
                "user_ip": request.remote_addr if in_request else None,
                # Raw header, so mobile vs desktop is decided when the trail
                # is read and can be reclassified later. None when absent.
                "user_agent": request.headers.get("User-Agent") if in_request else None,
                "payload": payload
            },
            "route": request.path if in_request else None,
            "method": request.method.lower() if in_request else None,
            "api": api_name
        }
