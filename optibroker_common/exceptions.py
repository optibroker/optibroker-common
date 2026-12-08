import json
import logging

from flask import Response, current_app
from werkzeug.exceptions import HTTPException

logger = logging.getLogger(__name__)


class ApplicationError(Exception):
    def __init__(self, message, code, http_code=500):
        super().__init__(message, code, http_code)
        self.message = message
        self.http_code = http_code
        self.code = code


class AuditDeliveryError(ApplicationError):
    """An audit record could not be delivered, after retrying.

    Raised by AuditLogger.log() so the request that made the change fails
    instead of carrying on with no record of it (FCA record-keeping). With
    register_exception_handlers() installed it becomes a 503 with error_code
    AUDIT_DELIVERY_FAILED; the undelivered record is in the service's ERROR log.
    """

    def __init__(self, message="The audit record for this action could not be stored.", event_id=None):
        super().__init__(message, "AUDIT_DELIVERY_FAILED", http_code=503)
        self.event_id = event_id


def application_error(e):
    return Response(response=json.dumps({"error_message": e.message, "error_code": e.code}), status=e.http_code)


def unhandled_exception(e):
    if isinstance(e, HTTPException):
        return Response(
            response=json.dumps({"error_message": e.description, "error_code": e.code}),
            status=e.code,
            content_type="application/json"
        )
    current_app.logger.exception('Unhandled Exception: %s', repr(e))
    return Response(response=json.dumps({"error_message": "Unexpected error.", "error_code": "XXX"}), status=500)


def register_exception_handlers(app):
    app.register_error_handler(ApplicationError, application_error)
    app.register_error_handler(Exception, unhandled_exception)

    app.logger.info("Exception handlers registered")
