import base64
import json
import logging
import os
import threading
import time

import jwt
import requests
from flask import abort, g, has_request_context, request
from jwt.exceptions import InvalidSignatureError, ExpiredSignatureError
from werkzeug.exceptions import HTTPException

from optibroker_common.timeouts import http_timeout

logger = logging.getLogger(__name__)

# Header carrying an application-level impersonation assertion. The caller keeps
# their own (actor) Keycloak JWT in Authorization; this header, minted and signed
# by permissions-api, states which subject they are acting as. See
# apply_impersonation_context().
IMPERSONATION_HEADER = "X-Impersonation-Context"

# PEM public key used to verify impersonation assertions (RS256). The matching
# private key lives ONLY in permissions-api, which mints the assertions; every
# other service only ever verifies. Set via
# optibroker_common.validation.configure(impersonation_public_key=...) or the
# IMPERSONATION_PUBLIC_KEY environment variable.
_impersonation_public_key = None


def _normalise_pem(value):
    """Return a real PEM string from a PEM (optionally with escaped newlines) or a
    base64-encoded PEM. Returns None for empty input."""
    if not value:
        return None
    value = value.strip()
    if "-----BEGIN" in value:
        return value.replace("\\n", "\n")
    try:
        return base64.b64decode(value).decode("utf-8")
    except Exception:
        return value


def set_impersonation_public_key(value):
    """Configure the public key used to verify impersonation assertions."""
    global _impersonation_public_key
    _impersonation_public_key = _normalise_pem(value)


def _get_impersonation_public_key():
    if _impersonation_public_key:
        return _impersonation_public_key
    return _normalise_pem(os.environ.get("IMPERSONATION_PUBLIC_KEY"))


# ── Who a token was issued for ─────────────────────────────────────────────
#
# A signature only proves that our Keycloak minted a token. It does not say
# which application the token was minted for: every client in a realm gets
# tokens signed with the same key. Until 1.6.0 audience was not checked at all,
# so a token obtained through any client in a tenant realm -- admin-cli (direct
# grants are on by default), account-console, a client someone adds for an
# integration -- was accepted by every service as if the user had signed in to
# Optibroker.
#
# What real tokens carry (local Keycloak 22, realm fsw, December 2026):
#   browser / CLI / Playwright user token via optibroker-client:
#       azp = "optibroker-client", aud = "account"
#   There are no client-credentials (service account) clients in any realm:
#   services call each other with a SecretKey or by forwarding the user's own
#   token, which keeps its azp. Token exchange is not enabled.
#
# "aud" alone is useless here: Keycloak puts "account" in it for any client
# whose user has the default account roles. So the rule is: a token is accepted
# when its azp, or one of its aud values, is in the allow-list -- and "account"
# is deliberately not in the default list.
#
# Keycloak also signs ID tokens with the realm key. An ID token is not a bearer
# credential, so a token whose "typ" says anything other than Bearer is refused
# under the same rule.

TOKEN_ALLOWED_AUDIENCES_ENV = "TOKEN_ALLOWED_AUDIENCES"
TOKEN_AUDIENCE_CHECK_DISABLED_ENV = "TOKEN_AUDIENCE_CHECK_DISABLED"
DEFAULT_ALLOWED_AUDIENCES = ("optibroker-client",)

_TRUE = ("1", "true", "yes", "on")
_audience_policy_logged = False


def allowed_audiences():
    """The client ids a token may have been issued to, from
    TOKEN_ALLOWED_AUDIENCES (comma-separated) or DEFAULT_ALLOWED_AUDIENCES.

    Setting the variable replaces the default; it does not add to it."""
    raw = os.environ.get(TOKEN_ALLOWED_AUDIENCES_ENV, "")
    configured = frozenset(a.strip() for a in raw.split(",") if a.strip())
    return configured or frozenset(DEFAULT_ALLOWED_AUDIENCES)


def audience_check_disabled():
    """The emergency escape hatch: TOKEN_AUDIENCE_CHECK_DISABLED=true."""
    return os.environ.get(TOKEN_AUDIENCE_CHECK_DISABLED_ENV, "").strip().lower() in _TRUE


def log_token_audience_policy(force=False):
    """Say, once per process, what tokens this service accepts. Called by
    validation.configure() at startup, and on the first token checked by a
    service that never calls it. Disabled enforcement is logged at CRITICAL so
    it cannot be missed in any log view."""
    global _audience_policy_logged
    if _audience_policy_logged and not force:
        return
    _audience_policy_logged = True
    if audience_check_disabled():
        logger.critical(
            "TOKEN AUDIENCE CHECK IS DISABLED (%s is set). This service accepts a token minted "
            "for ANY client of a trusted realm. This is an emergency setting only; unset it as "
            "soon as possible. Tokens that would have been refused are still logged.",
            TOKEN_AUDIENCE_CHECK_DISABLED_ENV,
        )
    else:
        logger.info("Accepting tokens issued to (azp/aud): %s", ", ".join(sorted(allowed_audiences())))


def _audiences_of(payload):
    aud = payload.get("aud")
    if isinstance(aud, str):
        return [aud]
    if isinstance(aud, (list, tuple)):
        return [a for a in aud if isinstance(a, str)]
    return []


def check_token_audience(payload):
    """Refuse (401) a verified token not issued for Optibroker.

    Call this only on a payload whose signature has already been verified --
    it decides nothing about authenticity, only about who the token was for.
    """
    log_token_audience_policy()
    allowed = allowed_audiences()
    azp = payload.get("azp")
    audiences = _audiences_of(payload)
    typ = payload.get("typ")

    problem = None
    if typ is not None and typ != "Bearer":
        problem = f"token type {typ!r} is not an access token"
    elif azp not in allowed and not any(a in allowed for a in audiences):
        problem = "token was not issued for this application"
    if problem is None:
        return

    if audience_check_disabled():
        logger.warning("Audience check disabled: accepting token that would be refused (%s; azp=%r aud=%r)",
                       problem, azp, audiences)
        return
    logger.warning("Rejected token: %s (azp=%r aud=%r)", problem, azp, audiences)
    abort(401, description="Token was not issued for this application.")


# The impersonation assertion (X-Impersonation-Context) is signed with a key
# that signs nothing else, so its signature already says what it is for. It is
# still given an audience check, so that the day staff-api starts stamping
# assertions with an "aud", nothing else signed with that key can stand in for
# one:
#   * an assertion that carries an "aud" must name IMPERSONATION_AUDIENCE;
#   * one that carries none is accepted, as today's are, unless
#     IMPERSONATION_REQUIRE_AUDIENCE=true -- turn that on once every minter
#     sets it.
IMPERSONATION_AUDIENCE = "optibroker-impersonation"
IMPERSONATION_REQUIRE_AUDIENCE_ENV = "IMPERSONATION_REQUIRE_AUDIENCE"


def _check_impersonation_audience(claims):
    audiences = _audiences_of(claims)
    if not audiences and claims.get("aud") is None:
        if os.environ.get(IMPERSONATION_REQUIRE_AUDIENCE_ENV, "").strip().lower() in _TRUE:
            abort(401, description="Invalid impersonation context: no audience.")
        return
    if IMPERSONATION_AUDIENCE not in audiences:
        abort(401, description="Invalid impersonation context: wrong audience.")


def get_bearer_token():
    """
    Retrieve the Bearer token from the Authorization header.
    """
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        return auth_header.split(" ")[1]
    else:
        abort(401, description="Authorization header is missing or invalid.")


def realm_from_trusted_issuer(issuer_url, keycloak_server_url):
    """The realm named by `issuer_url`, or 401 if that issuer is not ours.

    The issuer claim arrives on an UNVERIFIED token -- it is read before any
    signature has been checked, because it is what tells us which key to check
    the signature with. So it is an attacker's string until proven otherwise.

    Taking it at its word meant anyone could host their own JWKS, set
    iss to https://their-server/realms/<a-real-realm>, sign a token with their
    own key, and have us fetch their key and accept it. The realm allow-list did
    not help: the realm name was read from that same string, so any real realm
    passed. It was a complete authentication bypass on every service using this
    library -- the attacker chose the tenant and the roles.

    An issuer is ours only when it is exactly <keycloak_server_url>/realms/<realm>
    for one realm segment. Requiring "/realms/" immediately after the configured
    URL is what stops a look-alike host: https://our-keycloak.example.com.evil
    does not match https://our-keycloak.example.com + "/realms/".
    """
    server = (keycloak_server_url or '').rstrip('/')
    if not server:
        abort(401, description="Untrusted token issuer.")

    # Tokens minted against a Keycloak reached on localhost carry that as their
    # issuer. Rewritten before the check, never after it.
    issuer = (issuer_url or '').replace('http://localhost:8080', server)

    prefix = f"{server}/realms/"
    if not issuer.startswith(prefix):
        logger.warning("Rejected token from untrusted issuer: %s", issuer)
        abort(401, description="Untrusted token issuer.")

    realm = issuer[len(prefix):]
    # Exactly one path segment. Anything else is either not a Keycloak issuer or
    # is reaching for somewhere else on the server.
    if not realm or '/' in realm or realm in ('.', '..'):
        logger.warning("Rejected token from untrusted issuer: %s", issuer)
        abort(401, description="Untrusted token issuer.")

    return realm


# ── Caches ─────────────────────────────────────────────────────────────────
#
# Verifying a token used to cost four round trips to Keycloak on every request:
# an admin login and the realm list (for get_realms_func), then the realm's
# openid-configuration and its JWKS. About 0.7s per call, on every API (OB-78).
#
# Both are now cached per process. What is cached, and what is not:
#
# - Signing keys, per (trusted server, realm). The realm comes from
#   realm_from_trusted_issuer(), which has already refused any issuer that is
#   not ours, so an attacker-chosen `iss` can never select, populate or poison
#   an entry (OB-55). A key is only ever looked up in its own realm's entry.
# - The valid-realm list, per get_realms_func.
#
# A miss is never trusted as final. An unknown `kid` (keys rotated, or the realm
# was deleted and recreated) and an unknown realm (just onboarded) each trigger
# a refetch -- but at most once per REFRESH_MIN_INTERVAL for that entry, so a
# caller spraying made-up kids or realm names cannot turn the cache into a way
# of hammering Keycloak. Within that window the miss is simply refused.
#
# A realm that drops out of the list on refresh also loses its cached keys, so a
# deleted tenant's tokens stop verifying within REALMS_TTL.
#
# The two windows this leaves, both deliberate and both bounded:
# - Key rotation: a token signed with a brand-new kid is refused until the next
#   permitted refetch -- at most REFRESH_MIN_INTERVAL (10s). Unknown-kid spraying
#   cannot stretch it, since the spray is itself what refetches (and learns the
#   new key). Keycloak keeps the old key active alongside a new one by default,
#   so a rotation done that way sees no refusals at all.
# - Offboarding: a deleted tenant's still-unexpired tokens keep verifying for up
#   to REALMS_TTL (60s) after the realm is removed (QA measured 61s).
#
# When Keycloak cannot be reached (1.6.0). Every call to it has a timeout (see
# optibroker_common.timeouts), and a failed refresh no longer fails the request
# outright: a key or realm list that is past its TTL but younger than
# MAX_STALE (default 1h) keeps being used, with a warning, and the refresh is
# retried at most once per REFRESH_MIN_INTERVAL -- so a slow Keycloak costs one
# request a timeout every 10s, not every request a timeout. Beyond MAX_STALE,
# or with nothing cached, the request fails with 503 as before. A key Keycloak
# no longer lists is never resurrected: the fallback applies only to failures
# to reach Keycloak, not to answers from it.

JWKS_TTL = int(os.environ.get("KEYCLOAK_JWKS_CACHE_TTL", "300"))
REALMS_TTL = int(os.environ.get("KEYCLOAK_REALMS_CACHE_TTL", "60"))
REFRESH_MIN_INTERVAL = int(os.environ.get("KEYCLOAK_CACHE_MIN_REFRESH", "10"))
MAX_STALE = int(os.environ.get("KEYCLOAK_CACHE_MAX_STALE", "3600"))

_cache_lock = threading.Lock()
# "fetched" is when the content was last obtained; "attempted" when a refresh
# was last started, successful or not, which is what rate-limits refetching.
_jwks_cache = {}    # (server, realm) -> {"keys": {kid: jwk_dict}, "fetched": t, "attempted": t}
_realms_cache = {}  # get_realms_func -> {"realms": set, "fetched": t, "attempted": t}


class KeyFetchError(Exception):
    """Keycloak could not be reached, or did not answer with a usable JWKS."""


def clear_caches():
    """Forget every cached key and realm list (tests, or after a known rotation)."""
    with _cache_lock:
        _jwks_cache.clear()
        _realms_cache.clear()


def _fetch_jwks(server, realm):
    """The realm's signing keys, straight from our own Keycloak, as {kid: jwk}."""
    openid_config_url = f"{server}/realms/{realm}/.well-known/openid-configuration"
    try:
        response = requests.get(openid_config_url, timeout=http_timeout())
        response.raise_for_status()
        jwks_uri = response.json()['jwks_uri']
    except (requests.RequestException, ValueError, KeyError, TypeError) as err:
        raise KeyFetchError(f"Failed to retrieve OpenID configuration: {err}") from err

    # Our own Keycloak answered, so its jwks_uri is trustworthy -- but a
    # misconfigured or compromised realm should not be able to send us
    # somewhere else for the key either.
    if not isinstance(jwks_uri, str) or not jwks_uri.startswith(f"{server}/"):
        logger.warning("Keycloak returned a JWKS URI outside %s: %s", server, jwks_uri)
        abort(401, description="Untrusted token issuer.")

    try:
        response = requests.get(jwks_uri, timeout=http_timeout())
        response.raise_for_status()
        return {key['kid']: key for key in response.json()['keys']}
    except (requests.RequestException, ValueError, KeyError, TypeError) as err:
        raise KeyFetchError(f"Failed to retrieve signing keys: {err}") from err


def _rsa_key(jwk):
    return jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))


def get_public_key(issuer_url, kid, keycloak_server_url):
    """
    Retrieve the public key for `kid` from the realm named by a trusted issuer.
    """
    # Built from the Keycloak we are configured to trust and the realm it named,
    # never from the URL in the token.
    realm = realm_from_trusted_issuer(issuer_url, keycloak_server_url)
    server = keycloak_server_url.rstrip('/')
    cache_key = (server, realm)
    now = time.monotonic()

    with _cache_lock:
        entry = _jwks_cache.get(cache_key)
        age = now - entry["fetched"] if entry is not None else None
        if entry is not None and age < JWKS_TTL and kid in entry["keys"]:
            return _rsa_key(entry["keys"][kid])
        # Stale, or a kid we have not seen. Refetch -- unless we tried moments
        # ago, in which case the kid is simply unknown (or Keycloak is down).
        may_refetch = entry is None or now - entry["attempted"] >= REFRESH_MIN_INTERVAL
        if may_refetch and entry is not None:
            # Claimed under the lock, so concurrent requests on a stale entry
            # do not all go to Keycloak at once.
            entry["attempted"] = now
        # What we can fall back on if Keycloak cannot be reached.
        stale_key = entry["keys"].get(kid) if entry is not None and age < MAX_STALE else None

    if may_refetch:
        try:
            keys = _fetch_jwks(server, realm)
        except KeyFetchError as err:
            if stale_key is not None:
                logger.warning("Keycloak unreachable for realm %s (%s); using its cached signing key "
                               "fetched %.0fs ago", realm, err, age)
                return _rsa_key(stale_key)
            logger.error("Keycloak unreachable for realm %s and no usable cached key: %s", realm, err)
            abort(503, description=str(err))
        fetched = time.monotonic()
        with _cache_lock:
            _jwks_cache[cache_key] = {"keys": keys, "fetched": fetched, "attempted": fetched}
        if kid in keys:
            return _rsa_key(keys[kid])
    elif stale_key is not None:
        # A refresh was tried within the interval and has not replaced the
        # entry -- it failed, or is in flight. Keep serving what we had.
        return _rsa_key(stale_key)

    abort(400, description="Public key not found.")


def realm_is_valid(realm_name, get_realms_func):
    """Whether `realm_name` is in get_realms_func()'s list, cached for REALMS_TTL.

    A realm missing from a fresh list triggers one rate-limited refresh, so a
    newly onboarded tenant is accepted at once. A realm gone from the refreshed
    list also has its signing keys evicted.

    If the list cannot be refreshed, a cached list younger than MAX_STALE is
    used instead; with nothing usable cached the failure propagates as before.
    """
    now = time.monotonic()
    with _cache_lock:
        entry = _realms_cache.get(get_realms_func)
        age = now - entry["fetched"] if entry is not None else None
        if entry is not None and age < REALMS_TTL and realm_name in entry["realms"]:
            return True
        may_refetch = entry is None or now - entry["attempted"] >= min(REFRESH_MIN_INTERVAL, REALMS_TTL)
        if may_refetch and entry is not None:
            entry["attempted"] = now
        previous = entry["realms"] if entry else set()
        usable_stale = entry is not None and age < MAX_STALE

    if not may_refetch:
        return usable_stale and realm_name in previous

    try:
        realms = set(get_realms_func())
    except Exception as err:  # noqa: BLE001 -- whatever the service's function raises
        if not usable_stale:
            raise
        logger.warning("Could not refresh the realm list (%s); using the list fetched %.0fs ago", err, age)
        return realm_name in previous
    fetched = time.monotonic()
    with _cache_lock:
        _realms_cache[get_realms_func] = {"realms": realms, "fetched": fetched, "attempted": fetched}
        for gone in previous - realms:
            for cache_key in [k for k in _jwks_cache if k[1] == gone]:
                del _jwks_cache[cache_key]
    return realm_name in realms


def verify_bearer_token(token, algorithm, keycloak_server_url):
    """The claims of a Keycloak access token, once it is proven to be ours and
    for us; otherwise abort (401, or 503 if Keycloak cannot be reached).

    The only claims read before the signature is checked are ``kid`` and
    ``iss``, and only to choose which of OUR keys to check it with:
    realm_from_trusted_issuer() refuses any issuer that is not our Keycloak. No
    unverified claim is returned or used for any decision about the caller.

    Then: signature (algorithm pinned by the caller), expiry (required),
    issuer present, and check_token_audience(). Services that verify tokens
    themselves should call this rather than jwt.decode, so they get the same
    checks.
    """
    try:
        unverified_header = jwt.get_unverified_header(token)
        unverified_claims = jwt.decode(token, options={"verify_signature": False, "verify_aud": False})

        kid = unverified_header['kid']
        issuer = unverified_claims['iss']

        public_key = get_public_key(issuer, kid, keycloak_server_url)

        # PyJWT's own audience check is off because it can only demand one
        # exact value in "aud"; Keycloak's "aud" is "account", and the client is
        # in "azp". check_token_audience() below applies the real rule.
        verified_payload = jwt.decode(
            token, public_key, algorithms=[algorithm],
            options={"verify_aud": False, "require": ["exp", "iss"]}
        )
    except InvalidSignatureError:
        abort(401, description="Invalid token signature.")
    except ExpiredSignatureError:
        abort(401, description="Expired token signature.")
    except (KeyError, TypeError):
        abort(401, description="Token verification failed: malformed token.")
    except jwt.PyJWTError as jwt_err:
        abort(401, description=f"Token verification failed: {jwt_err}")

    check_token_audience(verified_payload)
    return verified_payload


def verify_jwt_or_secret_key(algorithm, keycloak_server_url, secret_keys=None):
    """
    Verify either a JWT token or a secret key.

    Args:
        algorithm: JWT algorithm (e.g. 'RS256').
        keycloak_server_url: Base URL of the Keycloak server.
        secret_keys: Optional list of valid secret keys for SecretKey auth.
    """
    if secret_keys is None:
        secret_keys = []

    auth_header = request.headers.get("Authorization")

    if not auth_header:
        abort(401, description="Authorization header is missing.")

    if auth_header.startswith("Bearer "):
        return verify_bearer_token(auth_header.split(" ")[1], algorithm, keycloak_server_url)

    elif auth_header.startswith("SecretKey "):
        secret_key = auth_header.split(" ")[1]
        if secret_key in secret_keys:
            return {
                "user": "sqs_feeder",
                "permissions": ["sqs_feeder_access"],
                "auth_method": "secret_key",
                "realm": request.headers.get("X-Keycloak-Realm")
            }
        else:
            abort(403, description="Invalid secret key.")

    abort(401, description="Authorization header is invalid.")


def extract_actor(payload):
    """Return the real actor id from an RFC 8693 ``act`` (actor) claim.

    Keycloak's token-exchange impersonation flow embeds the user who initiated
    the impersonation in the token's ``act`` claim (``{"act": {"sub": "<id>"}}``).
    When a user "Steve" is acting as "Sarah", the token's ``sub`` is Sarah and
    ``act.sub`` is Steve.

    Returns ``(real_actor_id, is_impersonating)``: the actor's user id and True
    when an actor claim is present, otherwise ``(None, False)``.
    """
    act = payload.get("act")
    if isinstance(act, dict):
        actor_sub = act.get("sub")
        if actor_sub:
            return actor_sub, True
    return None, False


def _claim(payload, key):
    value = payload.get(key)
    if isinstance(value, str):
        value = value.strip()
    return value or None


def display_name_claims(payload, is_impersonating):
    """``(name, preferred_username)`` for attributing what the caller does.

    From the verified token: ``name``, else ``given_name`` + ``family_name``,
    and ``preferred_username``. Under Keycloak token-exchange impersonation
    (an ``act`` claim) the token's name claims are the impersonated subject's,
    not the actor's, so both are None rather than credit the subject with
    what the actor did; ``real_actor_id`` still names the actor by id.
    """
    if is_impersonating:
        return None, None
    given = ' '.join(p for p in (_claim(payload, 'given_name'), _claim(payload, 'family_name')) if p)
    return _claim(payload, 'name') or given or None, _claim(payload, 'preferred_username')


def get_current_user_permissions(algorithm, keycloak_server_url, secret_keys=None, get_realms_func=None):
    """
    Extract user permissions from the verified JWT payload.

    Args:
        algorithm: JWT algorithm.
        keycloak_server_url: Base URL of the Keycloak server.
        secret_keys: Optional list of valid secret keys.
        get_realms_func: Optional callable that returns a list of valid realm names.
    """
    verified_payload = verify_jwt_or_secret_key(algorithm, keycloak_server_url, secret_keys)

    if verified_payload.get('auth_method') != "secret_key":
        user_id = verified_payload.get("sub")
        roles = verified_payload.get("realm_access", {}).get("roles", [])
        # Same rule as the key fetch: the realm is whatever our own Keycloak
        # named, not whatever the string happened to end with.
        realm_name = realm_from_trusted_issuer(verified_payload.get("iss"), keycloak_server_url)

        if not user_id:
            abort(401, description="Invalid token: Missing user_id.")

        if get_realms_func is not None and not realm_is_valid(realm_name, get_realms_func):
            abort(401, description="Invalid Realm: not in list of valid Realms.")

        # When the token was minted via impersonation (Keycloak token exchange),
        # user_id is the impersonated subject and real_actor_id is who is really
        # acting. For non-impersonated tokens the two are the same, so callers
        # can always attribute audit to real_actor_id.
        real_actor_id, is_impersonating = extract_actor(verified_payload)
        # The caller's display name, for attribution (activity authors, who
        # decided something). Only ever from the verified token. Application-
        # level impersonation below keeps it, because the bearer token there is
        # the actor's own, so it names the real actor.
        name, preferred_username = display_name_claims(verified_payload, is_impersonating)
        current_user = {
            "user_id": user_id,
            "permissions": roles,
            "realm": realm_name,
            "is_impersonating": is_impersonating,
            "real_actor_id": real_actor_id or user_id,
            "name": name,
            "preferred_username": preferred_username,
        }

        # Application-level impersonation: if the caller also presents a valid,
        # signed impersonation assertion, resolve the request to the subject.
        return apply_impersonation_context(current_user)

    return verified_payload


def apply_impersonation_context(current_user):
    """Resolve the request to an impersonated subject when a valid assertion is
    present, otherwise return ``current_user`` unchanged.

    The caller authenticates as themselves (their own Keycloak JWT). An optional
    ``X-Impersonation-Context`` header -- a short-lived JWT minted and RS256-signed
    by permissions-api after it checked the caller's impersonation grant -- states
    which subject they are acting as, and carries the subject's realm roles so
    downstream permission checks apply the subject's access, not the actor's.

    Security properties enforced here:
      * signature verified with the impersonation public key, algorithm pinned to
        RS256 (no alg-confusion / ``none``);
      * expiry enforced (assertions are short-lived, re-minted as needed);
      * bound to the caller -- the assertion's ``actor_id`` must equal the
        authenticated user's id, so it cannot be replayed by anyone else;
      * realm-scoped -- must match the caller's realm.

    Fails closed: if an assertion is present but cannot be verified (or this
    service has no public key configured) the request is rejected, so a broken or
    forged header can never fall through and be treated as the actor.
    """
    assertion = request.headers.get(IMPERSONATION_HEADER)
    if not assertion:
        return current_user

    public_key = _get_impersonation_public_key()
    if not public_key:
        abort(401, description="Impersonation is not configured on this service.")

    try:
        # Expiry is required, not just checked when present: an assertion
        # without "exp" would otherwise be valid forever.
        claims = jwt.decode(assertion, public_key, algorithms=["RS256"],
                            options={"verify_aud": False, "require": ["exp"]})
    except ExpiredSignatureError:
        abort(401, description="Impersonation context has expired.")
    except jwt.PyJWTError as err:
        abort(401, description=f"Invalid impersonation context: {err}")

    _check_impersonation_audience(claims)

    actor_id = claims.get("actor_id")
    subject_id = claims.get("subject_id")
    assertion_realm = claims.get("realm")
    subject_roles = claims.get("roles", [])

    if not actor_id or not subject_id:
        abort(401, description="Malformed impersonation context.")

    # The assertion may only be used by the actor it was minted for, in-realm.
    if actor_id != current_user.get("user_id"):
        abort(403, description="Impersonation context does not belong to the caller.")
    if assertion_realm and assertion_realm != current_user.get("realm"):
        abort(403, description="Impersonation context realm mismatch.")

    return {
        **current_user,
        "user_id": subject_id,
        "permissions": subject_roles,
        "is_impersonating": True,
        "real_actor_id": actor_id,
        "impersonator_id": actor_id,
    }


def get_impersonation_context():
    """Impersonation info for the current request, for audit use.

    Returns a dict with ``is_impersonating``, ``real_actor_id`` and
    ``impersonated_user_id``, taken only from a VERIFIED identity:

    * the ``current_user`` the ``get_current_user`` decorator already verified
      for this request, when there is one;
    * otherwise the request's bearer token and impersonation assertion,
      verified here exactly as the decorator would, if this service has called
      ``validation.configure()``.

    Until 1.6.0 both were decoded without checking any signature, so on a route
    not guarded by the decorator anyone could put any user id into the audit
    trail as the real actor just by sending a hand-made token. Anything that
    cannot be verified now yields the empty default rather than a guess.
    """
    default = {"is_impersonating": False, "real_actor_id": None, "impersonated_user_id": None}
    if not has_request_context():
        return default

    current_user = getattr(g, "optibroker_current_user", None)
    if not isinstance(current_user, dict):
        current_user = _verify_request_for_enrichment()
    if not isinstance(current_user, dict) or current_user.get("auth_method") == "secret_key":
        return default

    subject = current_user.get("user_id")
    is_impersonating = bool(current_user.get("is_impersonating"))
    return {
        "is_impersonating": is_impersonating,
        "real_actor_id": current_user.get("real_actor_id") or subject,
        "impersonated_user_id": subject,
    }


def _verify_request_for_enrichment():
    """This request's verified ``current_user``, or None if it has no
    credentials, they do not verify, or this service never configured
    validation. Never aborts."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None
    # Imported here: validation imports this module.
    from optibroker_common import validation
    config = validation._auth_config
    if not config:
        return None
    try:
        return get_current_user_permissions(
            config["algorithm"], config["keycloak_server_url"],
            config.get("secret_keys"), config.get("get_realms_func"),
        )
    except HTTPException:
        return None


def has_permission(required_permissions, algorithm, keycloak_server_url,
                   secret_keys=None, allow_secret_key=False, get_realms_func=None):
    """
    Check if the current user has the required permissions.

    Args:
        required_permissions: List of permission strings required.
        algorithm: JWT algorithm.
        keycloak_server_url: Base URL of the Keycloak server.
        secret_keys: Optional list of valid secret keys.
        allow_secret_key: Whether to allow secret key auth on this route.
        get_realms_func: Optional callable that returns a list of valid realm names.
    """
    current_user = get_current_user_permissions(algorithm, keycloak_server_url, secret_keys, get_realms_func)

    user_permissions = current_user.get('permissions', [])
    auth_method = current_user.get('auth_method')

    if auth_method == "secret_key":
        if "sqs_feeder_access" in user_permissions and allow_secret_key:
            return current_user
        else:
            abort(403, description="SQS Feeder is not authorized for this route.")
    else:
        for permission in required_permissions:
            if permission not in user_permissions:
                abort(403, description=f"Missing permission: {permission}")

    return current_user
