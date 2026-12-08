"""Timeouts for every outbound call this library makes.

``requests`` waits forever by default, and so, for practical purposes, does
boto3 (60s to connect, 60s per read, retried). Token verification calls
Keycloak on the request path, so one Keycloak that accepts connections but
never answers used to hold every request thread of every service until the
service stopped serving altogether.

Both values are seconds and can be overridden per service:

    OPTIBROKER_HTTP_CONNECT_TIMEOUT   default 3.05
    OPTIBROKER_HTTP_READ_TIMEOUT      default 10

They are read on every call, so a test (or an operator restarting with a new
environment) never sees a stale value. A value that is not a positive number is
ignored with a warning rather than turning into "no timeout".
"""
import logging
import os

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_ENV = "OPTIBROKER_HTTP_CONNECT_TIMEOUT"
READ_TIMEOUT_ENV = "OPTIBROKER_HTTP_READ_TIMEOUT"

# Just over a multiple of 3s, the TCP retransmission window, as requests advises.
DEFAULT_CONNECT_TIMEOUT = 3.05
DEFAULT_READ_TIMEOUT = 10.0


def _seconds(env_name, default):
    raw = os.environ.get(env_name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        value = 0
    if value <= 0:
        logger.warning("Ignoring %s=%r: not a positive number of seconds; using %s", env_name, raw, default)
        return default
    return value


def connect_timeout():
    return _seconds(CONNECT_TIMEOUT_ENV, DEFAULT_CONNECT_TIMEOUT)


def read_timeout():
    return _seconds(READ_TIMEOUT_ENV, DEFAULT_READ_TIMEOUT)


def http_timeout():
    """``(connect, read)`` for a ``requests`` call's ``timeout=``."""
    return connect_timeout(), read_timeout()
