"""A token is accepted only if it was issued for Optibroker (1.6.0).

The claims below are the shape of real tokens from the local Keycloak 22:
optibroker-client user tokens carry azp=optibroker-client and aud=account.
"""
import logging
import time
from unittest.mock import patch

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask
from werkzeug.exceptions import HTTPException

from optibroker_common import authentication as auth
from optibroker_common.validation import configure, get_current_user

KEYCLOAK = "http://keycloak"
ISSUER = f"{KEYCLOAK}/realms/fsw"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_PEM = _KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def real_user_claims(**overrides):
    claims = {
        "iss": ISSUER, "sub": "user-1", "typ": "Bearer", "azp": "optibroker-client", "aud": "account",
        "exp": int(time.time()) + 300, "iat": int(time.time()), "scope": "openid profile email",
        "realm_access": {"roles": ["STAFF"]},
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def token(**overrides):
    return jwt.encode(real_user_claims(**overrides), _KEY, algorithm="RS256", headers={"kid": "k1"})


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config["TESTING"] = True
    return app


@pytest.fixture(autouse=True)
def our_key():
    with patch("optibroker_common.authentication.get_public_key", return_value=_PUBLIC_PEM):
        yield


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv(auth.TOKEN_ALLOWED_AUDIENCES_ENV, raising=False)
    monkeypatch.delenv(auth.TOKEN_AUDIENCE_CHECK_DISABLED_ENV, raising=False)
    monkeypatch.delenv(auth.IMPERSONATION_REQUIRE_AUDIENCE_ENV, raising=False)


def verify(app, tok):
    with app.test_request_context(headers={"Authorization": f"Bearer {tok}"}):
        return auth.verify_jwt_or_secret_key("RS256", KEYCLOAK)


def refused(app, tok):
    with pytest.raises(HTTPException) as exc:
        verify(app, tok)
    return exc.value


class TestAcceptedTokens:
    def test_a_real_optibroker_client_user_token(self, app):
        assert verify(app, token())["sub"] == "user-1"

    def test_the_client_named_in_aud_instead_of_azp(self, app):
        assert verify(app, token(azp="some-gateway", aud=["account", "optibroker-client"]))

    def test_a_token_with_no_typ_still_passes_on_azp(self, app):
        assert verify(app, token(typ=None))


class TestRefusedTokens:
    @pytest.mark.parametrize("azp", ["admin-cli", "account-console", "security-admin-console", "broker"])
    def test_another_client_of_the_same_realm(self, app, azp):
        err = refused(app, token(azp=azp))
        assert err.code == 401
        assert "not issued for this application" in err.description

    def test_aud_account_alone_is_not_enough(self, app):
        # Keycloak puts "account" in aud for almost any client; it proves nothing.
        assert refused(app, token(azp="admin-cli", aud="account")).code == 401

    def test_no_azp_and_no_aud(self, app):
        assert refused(app, token(azp=None, aud=None)).code == 401

    def test_an_id_token_is_not_a_bearer_credential(self, app):
        # Signed by the same realm key and with azp=optibroker-client.
        assert refused(app, token(typ="ID", aud="optibroker-client")).code == 401

    def test_a_token_without_exp_is_refused(self, app):
        err = refused(app, token(exp=None))
        assert err.code == 401
        assert "exp" in err.description

    def test_a_token_without_kid_is_a_401_not_a_500(self, app):
        tok = jwt.encode(real_user_claims(), _KEY, algorithm="RS256")
        assert refused(app, tok).code == 401

    def test_a_token_signed_by_someone_else(self, app):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        tok = jwt.encode(real_user_claims(), other, algorithm="RS256", headers={"kid": "k1"})
        assert refused(app, tok).code == 401


class TestConfiguration:
    def test_the_env_replaces_the_default(self, app, monkeypatch):
        monkeypatch.setenv(auth.TOKEN_ALLOWED_AUDIENCES_ENV, " partner-portal , other ")
        assert auth.allowed_audiences() == {"partner-portal", "other"}
        assert verify(app, token(azp="partner-portal"))
        assert refused(app, token()).code == 401  # optibroker-client no longer listed

    def test_an_empty_env_means_the_default(self, monkeypatch):
        monkeypatch.setenv(auth.TOKEN_ALLOWED_AUDIENCES_ENV, " , ")
        assert auth.allowed_audiences() == {"optibroker-client"}


class TestEscapeHatch:
    @pytest.mark.parametrize("value", ["true", "TRUE", "1", "yes", "on"])
    def test_disabled_accepts_any_client_and_says_so(self, app, monkeypatch, caplog, value):
        monkeypatch.setenv(auth.TOKEN_AUDIENCE_CHECK_DISABLED_ENV, value)
        with caplog.at_level(logging.WARNING, logger="optibroker_common.authentication"):
            assert verify(app, token(azp="admin-cli"))
        assert "would be refused" in caplog.text
        assert "admin-cli" in caplog.text

    @pytest.mark.parametrize("value", ["", "false", "0", "no"])
    def test_anything_else_keeps_it_on(self, app, monkeypatch, value):
        monkeypatch.setenv(auth.TOKEN_AUDIENCE_CHECK_DISABLED_ENV, value)
        assert refused(app, token(azp="admin-cli")).code == 401

    def test_the_hatch_does_not_skip_the_signature(self, app, monkeypatch):
        monkeypatch.setenv(auth.TOKEN_AUDIENCE_CHECK_DISABLED_ENV, "true")
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        tok = jwt.encode(real_user_claims(), other, algorithm="RS256", headers={"kid": "k1"})
        assert refused(app, tok).code == 401

    def test_startup_logs_disabled_enforcement_at_critical(self, monkeypatch, caplog):
        monkeypatch.setenv(auth.TOKEN_AUDIENCE_CHECK_DISABLED_ENV, "true")
        with caplog.at_level(logging.INFO, logger="optibroker_common.authentication"):
            configure("RS256", KEYCLOAK)
        critical = [r for r in caplog.records if r.levelno == logging.CRITICAL]
        assert critical and "TOKEN AUDIENCE CHECK IS DISABLED" in critical[0].getMessage()

    def test_startup_logs_the_allow_list(self, caplog):
        with caplog.at_level(logging.INFO, logger="optibroker_common.authentication"):
            configure("RS256", KEYCLOAK)
        assert "optibroker-client" in caplog.text
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


class TestThroughTheDecorator:
    def test_the_decorator_refuses_another_clients_token(self, app):
        configure("RS256", KEYCLOAK)

        @app.route("/x")
        @get_current_user()
        def x(current_user):
            return current_user["user_id"]

        client = app.test_client()
        assert client.get("/x", headers={"Authorization": f"Bearer {token()}"}).status_code == 200
        assert client.get("/x", headers={"Authorization": f"Bearer {token(azp='admin-cli')}"}).status_code == 401


class TestImpersonationAssertionAudience:
    """The X-Impersonation-Context assertion: an "aud" it carries must be ours;
    none is accepted (today's assertions have none) unless required by env."""

    def setup_method(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        auth.set_impersonation_public_key(self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())

    def teardown_method(self):
        auth.set_impersonation_public_key(None)

    def assertion(self, **extra):
        claims = {"actor_id": "steve", "subject_id": "sarah", "realm": "fsw", "roles": ["X"],
                  "exp": int(time.time()) + 300, **extra}
        return jwt.encode({k: v for k, v in claims.items() if v is not None}, self.key, algorithm="RS256")

    def apply(self, app, assertion):
        actor = {"user_id": "steve", "realm": "fsw", "permissions": [], "is_impersonating": False}
        with app.test_request_context(headers={auth.IMPERSONATION_HEADER: assertion}):
            return auth.apply_impersonation_context(actor)

    def test_todays_assertion_without_aud_is_accepted(self, app):
        assert self.apply(app, self.assertion())["user_id"] == "sarah"

    def test_our_audience_is_accepted(self, app):
        assert self.apply(app, self.assertion(aud=auth.IMPERSONATION_AUDIENCE))["user_id"] == "sarah"

    def test_another_audience_is_refused(self, app):
        with pytest.raises(HTTPException) as exc:
            self.apply(app, self.assertion(aud="something-else"))
        assert exc.value.code == 401

    def test_missing_aud_is_refused_once_required(self, app, monkeypatch):
        monkeypatch.setenv(auth.IMPERSONATION_REQUIRE_AUDIENCE_ENV, "true")
        with pytest.raises(HTTPException) as exc:
            self.apply(app, self.assertion())
        assert exc.value.code == 401

    def test_an_assertion_without_exp_is_refused(self, app):
        # It would otherwise be valid forever.
        with pytest.raises(HTTPException) as exc:
            self.apply(app, self.assertion(exp=None))
        assert exc.value.code == 401
