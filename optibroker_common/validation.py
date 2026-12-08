import logging
from functools import wraps

from flask import g

from optibroker_common.authentication import (
    has_permission,
    log_token_audience_policy,
    set_impersonation_public_key,
)

logger = logging.getLogger(__name__)

_auth_config = {}


def configure(algorithm, keycloak_server_url, secret_keys=None, get_realms_func=None,
              impersonation_public_key=None):
    """
    Call this once at app startup to configure auth settings for the validation decorator.

    Args:
        algorithm: JWT algorithm (e.g. 'RS256').
        keycloak_server_url: Base URL of the Keycloak server.
        secret_keys: Optional list of valid secret keys for SecretKey auth.
        get_realms_func: Optional callable that returns a list of valid realm names.
        impersonation_public_key: Optional PEM (or base64-encoded PEM) public key
            used to verify app-level impersonation assertions. Falls back to the
            IMPERSONATION_PUBLIC_KEY environment variable when not provided.
    """
    _auth_config.update({
        "algorithm": algorithm,
        "keycloak_server_url": keycloak_server_url,
        "secret_keys": secret_keys,
        "get_realms_func": get_realms_func,
    })

    if impersonation_public_key is not None:
        set_impersonation_public_key(impersonation_public_key)

    # Startup is when an operator reads the logs; say which tokens are accepted,
    # and above all whether the audience check has been switched off.
    log_token_audience_policy(force=True)


def get_current_user(required_permissions=None, allow_secret_key=False):
    """
    Decorator to retrieve the current user and check their permissions.
    Restricts routes to specific permissions and optionally allows sqs_feeder_access.

    Must call configure() before using this decorator.
    """
    if required_permissions is None:
        required_permissions = []

    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not _auth_config:
                raise RuntimeError(
                    "optibroker_common.validation.configure() must be called before using get_current_user"
                )

            current_user = has_permission(
                required_permissions,
                algorithm=_auth_config["algorithm"],
                keycloak_server_url=_auth_config["keycloak_server_url"],
                secret_keys=_auth_config.get("secret_keys"),
                allow_secret_key=allow_secret_key,
                get_realms_func=_auth_config.get("get_realms_func"),
            )
            kwargs["current_user"] = current_user
            # Kept for the audit logger, which attributes each event to this
            # verified identity rather than copying the request's credentials
            # into the audit message (OB-509).
            g.optibroker_current_user = current_user
            return f(*args, **kwargs)

        return wrapper
    return decorator
