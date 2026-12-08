# Changelog

## 1.6.0

Security and record-keeping hardening. Three behaviour changes need a look
before a service moves its pin from 1.5.0; each has a setting to fall back on.

### Tokens must have been issued for Optibroker

Until now a token was accepted if our Keycloak had signed it, whichever client
it was issued to. Every client in a realm signs with the same key, so a token
from `admin-cli`, `account-console` or any client added later was as good as
one from the Optibroker app.

Now a Keycloak token is accepted only if its `azp`, or one of its `aud` values,
is in an allow-list. The default is `optibroker-client`, the one client every
caller uses today (the React app, the browser plugin, the `ob` CLI and the
Playwright suite). Real tokens carry `azp=optibroker-client`, `aud=account`.
`account` is deliberately not on the list, because Keycloak adds it for almost
any client. ID tokens (`typ` other than `Bearer`) and tokens without `exp` are
also refused now.

This applies to `verify_jwt_or_secret_key`, `get_current_user_permissions`,
`has_permission` and the `get_current_user` decorator, through the new
`verify_bearer_token()`. Services with their own copy of the decode step
(payments-api, risk-analysis-api, rwls-api) do not get it until they call
`verify_bearer_token()` in its place.

| Variable | Default | Meaning |
|---|---|---|
| `TOKEN_ALLOWED_AUDIENCES` | `optibroker-client` | Comma-separated client ids. Replaces the default; it does not add to it. |
| `TOKEN_AUDIENCE_CHECK_DISABLED` | unset | `true` turns enforcement off. **Emergency use only.** It logs at CRITICAL at startup, and logs every token that would have been refused. |

Impersonation assertions (`X-Impersonation-Context`):
- `exp` is now required. One without it was previously valid forever.
- An assertion that carries an `aud` must name `optibroker-impersonation`. One
  with no `aud` is accepted, as today's are, unless
  `IMPERSONATION_REQUIRE_AUDIENCE=true` is set. Turn that on once staff-api
  stamps the audience.

`get_impersonation_context()` no longer decodes tokens without checking their
signature. It takes the identity the decorator already verified. Failing that,
it verifies the request's credentials itself, if `validation.configure()` was
called. Failing both, it returns the empty default. This closes a hole in
unguarded routes that write audit records, where a hand-made token could name
any user as the real actor.

### Every outbound call has a timeout

All Keycloak calls (openid-configuration, JWKS, admin token, realm list, user
creation) now pass a timeout. So do SQS clients, through a botocore `Config`
with "standard" retries: 3 attempts for ordinary senders, and 1 for
`AuditSqsSender`, because `AuditLogger` does its own retrying.

| Variable | Default |
|---|---|
| `OPTIBROKER_HTTP_CONNECT_TIMEOUT` | `3.05` seconds |
| `OPTIBROKER_HTTP_READ_TIMEOUT` | `10` seconds |

The library keeps serving during a Keycloak outage. If a refresh of signing
keys or the realm list fails, the cached copy is used for up to
`KEYCLOAK_CACHE_MAX_STALE` seconds (default `3600`). The refresh is retried at
most once per `KEYCLOAK_CACHE_MIN_REFRESH` (10s), so a slow Keycloak costs one
request a timeout every 10s, not every request a timeout. If nothing usable is
cached, the request gets a 503. A key that Keycloak itself has stopped listing
is never served from the cache. `get_keycloak_realms` now turns a network
failure into a 503 instead of an unhandled exception.

### Audit records are no longer silently lost

`AuditLogger.log()` used to log any failure and carry on, so while the audit
queue was unavailable, changes were made with no record of them. Now:

- transient failures (connection errors, timeouts, throttling, 5xx) are retried
  with exponential backoff: `AUDIT_SEND_MAX_ATTEMPTS` (default 3) and
  `AUDIT_SEND_BACKOFF_SECONDS` (default 0.2, doubling). Permanent failures
  (access denied, no such queue) are not retried;
- once the final attempt fails, the record is written to the ERROR log
  (`AUDIT RECORD NOT DELIVERED ... Record: {...}`), without the request body,
  of which only the keys are kept, and still without credentials;
- then **`optibroker_common.exceptions.AuditDeliveryError` is raised**. It is
  an `ApplicationError`, so with `register_exception_handlers()` the request
  returns `503 {"error_code": "AUDIT_DELIVERY_FAILED"}`;
- `log(..., best_effort=True)` (keyword only) keeps the old behaviour for a
  caller whose record is optional. It logs at ERROR and returns `None`;
- `log()` now returns the record's `event_id`;
- outside a request context (background jobs) a record is still sent, with
  no route, IP or body. Previously that failed and was swallowed.

Most services call `audit.log()` *after* `db.commit()`. When delivery fails,
the change is saved but the caller gets a 503. Callers that retry a 503 should
expect the change to be there already.

### Upgrading a service

1. Pin `optibroker-common` at v1.6.0.
2. Nothing to set if the service only accepts tokens from the Optibroker app.
   Otherwise set `TOKEN_ALLOWED_AUDIENCES` to the full list.
3. Make sure `register_exception_handlers(app)` is installed, so a lost audit
   record returns a clean 503. Pass `best_effort=True` only where losing the
   record is acceptable, such as read-only audit of a page view.
4. Services with their own token decode (payments-api, risk-analysis-api,
   rwls-api): replace the `jwt.decode(..., options={"verify_aud": False})`
   step with `optibroker_common.authentication.verify_bearer_token(token,
   algorithm, keycloak_server_url)`.
5. Check the startup log shows `Accepting tokens issued to (azp/aud):
   optibroker-client`.
