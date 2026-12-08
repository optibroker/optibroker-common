"""Every outbound call has a timeout, and a Keycloak outage is ridden out on
cached keys and realms for up to MAX_STALE (1.6.0)."""
import json
import logging
from unittest.mock import MagicMock, patch

import jwt
import pytest
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask
from werkzeug.exceptions import HTTPException

from optibroker_common import authentication as auth
from optibroker_common import keycloak, sqs, timeouts

SERVER = "https://keycloak.example.com"
KC = {"server_url": SERVER, "client_id": "admin-cli", "admin_username": "u", "admin_password": "p"}


@pytest.fixture
def app():
    app = Flask(__name__)
    with app.app_context():
        yield app


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv(timeouts.CONNECT_TIMEOUT_ENV, raising=False)
    monkeypatch.delenv(timeouts.READ_TIMEOUT_ENV, raising=False)


class TestTimeoutValues:
    def test_defaults(self):
        assert timeouts.http_timeout() == (3.05, 10.0)

    def test_overridden_by_env(self, monkeypatch):
        monkeypatch.setenv(timeouts.CONNECT_TIMEOUT_ENV, "1.5")
        monkeypatch.setenv(timeouts.READ_TIMEOUT_ENV, "4")
        assert timeouts.http_timeout() == (1.5, 4.0)

    @pytest.mark.parametrize("bad", ["0", "-1", "soon", "  "])
    def test_a_bad_value_never_means_no_timeout(self, monkeypatch, bad):
        monkeypatch.setenv(timeouts.CONNECT_TIMEOUT_ENV, bad)
        assert timeouts.connect_timeout() == timeouts.DEFAULT_CONNECT_TIMEOUT


def _jwk(kid):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk["kid"] = kid
    return jwk


KEY_A = _jwk("a")


class Keycloak:
    """openid-configuration + JWKS for realm fsw; can be made to fail."""

    def __init__(self):
        self.calls = []
        self.down = False

    def get(self, url, *args, **kwargs):
        self.calls.append((url, kwargs.get("timeout")))
        if self.down:
            raise requests.ConnectTimeout("connect timed out")
        resp = MagicMock()
        if url.endswith("/.well-known/openid-configuration"):
            resp.json.return_value = {"jwks_uri": f"{SERVER}/realms/fsw/protocol/openid-connect/certs"}
        else:
            resp.json.return_value = {"keys": [KEY_A]}
        return resp


@pytest.fixture
def kc(monkeypatch):
    fake = Keycloak()
    monkeypatch.setattr(auth.requests, "get", fake.get)
    return fake


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: now[0])
    return now


def _key(kid="a"):
    return auth.get_public_key(f"{SERVER}/realms/fsw", kid, SERVER)


class TestKeyFetchTimeouts:
    def test_both_keycloak_calls_have_a_timeout(self, app, kc, clock, monkeypatch):
        monkeypatch.setenv(timeouts.READ_TIMEOUT_ENV, "7")
        _key()
        assert [t for _url, t in kc.calls] == [(3.05, 7.0), (3.05, 7.0)]


class TestCachedKeyOnFailure:
    def test_a_stale_key_is_used_while_keycloak_is_down(self, app, kc, clock, caplog):
        _key()
        kc.down = True
        clock[0] += auth.JWKS_TTL + 1
        with caplog.at_level(logging.WARNING):
            assert _key() is not None
        assert "using its cached signing key" in caplog.text

    def test_keycloak_is_retried_at_most_once_per_interval_while_down(self, app, kc, clock):
        _key()
        kc.down = True
        clock[0] += auth.JWKS_TTL + 1
        for _ in range(20):
            _key()
        assert len(kc.calls) == 3  # 2 for the first fetch, then one failed attempt

        clock[0] += auth.REFRESH_MIN_INTERVAL
        _key()
        assert len(kc.calls) == 4

    def test_recovery_replaces_the_stale_entry(self, app, kc, clock):
        _key()
        kc.down = True
        clock[0] += auth.JWKS_TTL + 1
        _key()
        kc.down = False
        clock[0] += auth.REFRESH_MIN_INTERVAL
        _key()
        assert auth._jwks_cache[(SERVER, "fsw")]["fetched"] == clock[0]

    def test_beyond_max_stale_it_fails_with_503(self, app, kc, clock):
        _key()
        kc.down = True
        clock[0] += auth.MAX_STALE
        with pytest.raises(HTTPException) as exc:
            _key()
        assert exc.value.code == 503

    def test_with_nothing_cached_it_fails_with_503(self, app, kc, clock):
        kc.down = True
        with pytest.raises(HTTPException) as exc:
            _key()
        assert exc.value.code == 503

    def test_an_unknown_kid_gets_no_stale_fallback(self, app, kc, clock):
        _key()
        kc.down = True
        clock[0] += auth.JWKS_TTL + 1
        with pytest.raises(HTTPException) as exc:
            _key("made-up")
        assert exc.value.code == 503

    def test_a_key_keycloak_dropped_is_not_resurrected(self, app, kc, clock, monkeypatch):
        # The fallback is for Keycloak being unreachable, not for Keycloak
        # answering that the key is gone.
        _key()
        clock[0] += auth.JWKS_TTL + 1
        key_b = _jwk("b")

        def rotated(url, *args, **kwargs):
            resp = MagicMock()
            if url.endswith("/.well-known/openid-configuration"):
                resp.json.return_value = {"jwks_uri": f"{SERVER}/realms/fsw/protocol/openid-connect/certs"}
            else:
                resp.json.return_value = {"keys": [key_b]}
            return resp
        monkeypatch.setattr(auth.requests, "get", rotated)
        with pytest.raises(HTTPException) as exc:
            _key("a")
        assert exc.value.code == 400
        clock[0] += 1  # and not on the next request either
        with pytest.raises(HTTPException):
            _key("a")

    def test_a_non_json_answer_counts_as_a_failure(self, app, kc, clock, monkeypatch):
        _key()
        clock[0] += auth.JWKS_TTL + 1
        bad = MagicMock()
        bad.json.side_effect = ValueError("not json")
        monkeypatch.setattr(auth.requests, "get", lambda *a, **k: bad)
        assert _key() is not None  # stale key, not a 500


class TestRealmListOnFailure:
    def test_a_stale_list_is_used_when_refresh_fails(self, app, clock):
        realms = MagicMock(return_value=["fsw"])
        assert auth.realm_is_valid("fsw", realms)
        realms.side_effect = HTTPException()
        clock[0] += auth.REALMS_TTL + 1
        assert auth.realm_is_valid("fsw", realms)
        assert not auth.realm_is_valid("other", realms)
        assert realms.call_count == 2  # the second check did not retry

    def test_beyond_max_stale_the_failure_propagates(self, app, clock):
        realms = MagicMock(return_value=["fsw"])
        auth.realm_is_valid("fsw", realms)
        realms.side_effect = RuntimeError("keycloak down")
        clock[0] += auth.MAX_STALE
        with pytest.raises(RuntimeError):
            auth.realm_is_valid("fsw", realms)

    def test_with_nothing_cached_the_failure_propagates(self, app, clock):
        realms = MagicMock(side_effect=RuntimeError("keycloak down"))
        with pytest.raises(RuntimeError):
            auth.realm_is_valid("fsw", realms)


class TestKeycloakAdminCallTimeouts:
    @patch("optibroker_common.keycloak.requests.post")
    def test_admin_token(self, post, app):
        post.return_value.json.return_value = {"access_token": "t"}
        keycloak.get_keycloak_admin_token(SERVER, "admin-cli", "u", "p")
        assert post.call_args.kwargs["timeout"] == (3.05, 10.0)

    @patch("optibroker_common.keycloak.requests.get")
    @patch("optibroker_common.keycloak.get_keycloak_admin_token", return_value="t")
    def test_realm_list(self, _token, get, app):
        get.return_value.json.return_value = [{"realm": "fsw"}]
        keycloak.get_keycloak_realms(**KC)
        assert get.call_args.kwargs["timeout"] == (3.05, 10.0)

    @patch("optibroker_common.keycloak.requests.get", side_effect=requests.ReadTimeout("slow"))
    @patch("optibroker_common.keycloak.get_keycloak_admin_token", return_value="t")
    def test_a_realm_list_timeout_is_a_503(self, _token, _get, app):
        with pytest.raises(HTTPException) as exc:
            keycloak.get_keycloak_realms(**KC)
        assert exc.value.code == 503

    @patch("optibroker_common.keycloak.requests.post")
    @patch("optibroker_common.keycloak.get_keycloak_admin_token", return_value="t")
    def test_create_user(self, _token, post, app):
        post.return_value.headers = {"Location": f"{SERVER}/admin/realms/fsw/users/abc"}
        keycloak.create_keycloak_user(**KC, realm="fsw", forename="A", surname="B")
        assert post.call_args.kwargs["timeout"] == (3.05, 10.0)


class TestSqsClientConfig:
    @patch("optibroker_common.sqs.boto3.resource")
    def test_senders_get_timeouts_and_bounded_retries(self, resource, monkeypatch):
        monkeypatch.setenv(timeouts.READ_TIMEOUT_ENV, "5")
        sqs.BaseSqsSender("q", "a", "s")
        config = resource.call_args.kwargs["config"]
        assert config.connect_timeout == 3.05
        assert config.read_timeout == 5.0
        assert config.retries == {"max_attempts": 3, "mode": "standard"}

    @patch("optibroker_common.sqs.boto3.resource")
    def test_the_audit_sender_leaves_retrying_to_the_audit_logger(self, resource):
        sqs.AuditSqsSender("audit", "a", "s")
        assert resource.call_args.kwargs["config"].retries["max_attempts"] == 1
