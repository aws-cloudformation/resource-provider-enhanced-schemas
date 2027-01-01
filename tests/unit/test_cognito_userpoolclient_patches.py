"""Manual patch constraints on AWS::Cognito::UserPoolClient."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _list(item):
    return {"type": "array", "items": item}


BASE = {
    "type": "object",
    "properties": {
        "AccessTokenValidity": _INT,
        "AllowedOAuthFlows": _list(_STR),
        "AllowedOAuthFlowsUserPoolClient": _BOOL,
        "AllowedOAuthScopes": _list(_STR),
        "CallbackURLs": _list(_STR),
        "ClientName": _STR,
        "DefaultRedirectURI": _STR,
        "EnablePropagateAdditionalUserContextData": _BOOL,
        "ExplicitAuthFlows": _list(_STR),
        "GenerateSecret": _BOOL,
        "IdTokenValidity": _INT,
        "LogoutURLs": _list(_STR),
        "RefreshTokenValidity": _INT,
        "TokenValidityUnits": _obj(AccessToken=_STR, IdToken=_STR, RefreshToken=_STR),
        "WriteAttributes": _list(_STR),
    },
}

URL = "https://example.com/cb"


def _oauth(*flows, **props):
    return {
        "AllowedOAuthFlowsUserPoolClient": True,
        "AllowedOAuthFlows": list(flows),
        "AllowedOAuthScopes": ["openid"],
        **props,
    }


def _tokens(access=None, id_=None, refresh=None, unit=None):
    values = {"Access": access, "Id": id_, "Refresh": refresh}
    client = {f"{k}TokenValidity": v for k, v in values.items() if v is not None}
    if unit:
        client["TokenValidityUnits"] = {
            f"{k}Token": unit for k, v in values.items() if v is not None
        }
    return client


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_cognito_userpoolclient")
    )
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "client",
    [
        pytest.param({}, id="empty"),
        pytest.param({"ClientName": " CLIENT_1\ta+=,.@- (1)"}, id="name"),
        pytest.param(
            {"CallbackURLs": [URL, "HTTPS://example.com/x", "myapp://cb"]}, id="callback schemes"
        ),
        pytest.param(
            {"CallbackURLs": ["http://localhost", "http://localhost:3000/cb"]},
            id="callback on localhost",
        ),
        pytest.param(
            {"CallbackURLs": ["http://127.0.0.1:3000/cb", "http://[::1]:3000/cb"]},
            id="callback on loopback addresses",
        ),
        pytest.param(
            {"CallbackURLs": ["http://u@localhost/x"], "LogoutURLs": ["http://u@localhost/x"]},
            id="user name before localhost",
        ),
        pytest.param({"CallbackURLs": ["arn:aws:sns:us-east-1:123456789012:x"]}, id="arn scheme"),
        pytest.param(
            {"LogoutURLs": [URL, "http://localhost:3000", "http://127.0.0.1/o", "http://[::1]/o"]},
            id="logout URLs",
        ),
        pytest.param({"CallbackURLs": [URL], "DefaultRedirectURI": URL}, id="default redirect"),
        pytest.param(_oauth("code", "implicit", CallbackURLs=[URL]), id="code and implicit"),
        pytest.param(_oauth("client_credentials", GenerateSecret=True), id="client credentials"),
        pytest.param(
            {
                "AllowedOAuthFlowsUserPoolClient": False,
                "AllowedOAuthFlows": [],
                "AllowedOAuthScopes": [],
                "CallbackURLs": [],
            },
            id="OAuth off",
        ),
        pytest.param(
            {"ExplicitAuthFlows": ["ADMIN_NO_SRP_AUTH", "USER_PASSWORD_AUTH"]}, id="legacy flows"
        ),
        pytest.param({"ExplicitAuthFlows": ["CUSTOM_AUTH_FLOW_ONLY"]}, id="legacy custom flow"),
        pytest.param(
            {"ExplicitAuthFlows": ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]},
            id="ALLOW_ flows",
        ),
        pytest.param(
            {"EnablePropagateAdditionalUserContextData": True, "GenerateSecret": True},
            id="propagate with a secret",
        ),
        pytest.param(
            {"EnablePropagateAdditionalUserContextData": False}, id="propagate off, no secret"
        ),
        pytest.param({"WriteAttributes": ["email", "phone_number"]}, id="write attributes"),
        pytest.param(_tokens(300, 300, 3600, "seconds"), id="seconds, lowest"),
        pytest.param(_tokens(86400, 86400, 315360000, "seconds"), id="seconds, highest"),
        pytest.param(_tokens(5, 5, 60, "minutes"), id="minutes, lowest"),
        pytest.param(_tokens(1440, 1440, 5256000, "minutes"), id="minutes, highest"),
        pytest.param(_tokens(1, 1, 1, "days"), id="one day"),
        pytest.param(_tokens(24, 24, 3650), id="default units, highest"),
        pytest.param(
            {"AccessTokenValidity": 24, "TokenValidityUnits": {"RefreshToken": "days"}},
            id="unit set for another token",
        ),
    ],
)
def test_user_pool_client_valid(validator, client):
    assert list(validator.iter_errors(client)) == []


@pytest.mark.parametrize(
    "client",
    [
        # Value '????' at 'clientName' failed to satisfy constraint
        pytest.param({"ClientName": "テスト用"}, id="name characters"),
        # http://example.com/cb cannot use the HTTP protocol.
        pytest.param({"CallbackURLs": ["http://example.com/cb"]}, id="http callback"),
        pytest.param({"CallbackURLs": ["HTTP://example.com/cb"]}, id="upper case http callback"),
        pytest.param({"LogoutURLs": ["http://example.com/out"]}, id="http logout"),
        # https://example.com/cb#frag cannot use fragment
        pytest.param({"CallbackURLs": [f"{URL}#frag"]}, id="callback fragment"),
        pytest.param({"LogoutURLs": [f"{URL}#frag"]}, id="logout fragment"),
        # The default redirect URI https://example.com/cb is not in the callback URIs list.
        pytest.param({"DefaultRedirectURI": URL}, id="default redirect without callbacks"),
        pytest.param(
            {"DefaultRedirectURI": URL, "CallbackURLs": []}, id="default redirect, empty callbacks"
        ),
        # AllowedOAuthFlows and AllowedOAuthScopes are required if user pool client is allowed to
        # use OAuth flows.
        pytest.param(
            {"AllowedOAuthFlowsUserPoolClient": True, "AllowedOAuthScopes": ["openid"]},
            id="no flows",
        ),
        pytest.param(_oauth(), id="empty flows"),
        pytest.param(
            {
                "AllowedOAuthFlowsUserPoolClient": True,
                "AllowedOAuthFlows": ["code"],
                "CallbackURLs": [URL],
            },
            id="no scopes",
        ),
        pytest.param(
            _oauth("code", CallbackURLs=[URL], AllowedOAuthScopes=[]),
            id="empty scopes",
        ),
        # CallbackUrls can not be empty when code flow or implicit flow is selected
        pytest.param(_oauth("code"), id="code without callbacks"),
        pytest.param(_oauth("code", CallbackURLs=[]), id="code with empty callbacks"),
        pytest.param(_oauth("implicit"), id="implicit without callbacks"),
        pytest.param(
            {"AllowedOAuthFlows": ["code"], "AllowedOAuthScopes": ["openid"]},
            id="code without callbacks, OAuth not enabled",
        ),
        # client_credentials flow can not be selected along with code flow or implicit flow.
        pytest.param(
            _oauth("client_credentials", "code", GenerateSecret=True, CallbackURLs=[URL]),
            id="client credentials and code",
        ),
        pytest.param(
            _oauth("client_credentials", "implicit", GenerateSecret=True, CallbackURLs=[URL]),
            id="client credentials and implicit",
        ),
        # client_credentials flow can not be selected if client does not have a client secret.
        pytest.param(_oauth("client_credentials"), id="client credentials without a secret"),
        pytest.param(
            _oauth("client_credentials", GenerateSecret=False), id="client credentials, secret off"
        ),
        # client_credentials flow can be selected only for confidential clients.
        pytest.param(
            {"AllowedOAuthFlows": ["client_credentials"]},
            id="client credentials without a secret, OAuth not enabled",
        ),
        # Auth flow name with prefix 'ALLOW' cannot be used with legacy auth flow names.
        *[
            pytest.param({"ExplicitAuthFlows": [flow, "ALLOW_REFRESH_TOKEN_AUTH"]}, id=flow)
            for flow in ("ADMIN_NO_SRP_AUTH", "CUSTOM_AUTH_FLOW_ONLY", "USER_PASSWORD_AUTH")
        ],
        # Client Secret is required to set EnablePropagateAdditionalUserContextData as true
        pytest.param(
            {"EnablePropagateAdditionalUserContextData": True}, id="propagate without a secret"
        ),
        pytest.param(
            {"EnablePropagateAdditionalUserContextData": True, "GenerateSecret": False},
            id="propagate, secret off",
        ),
        # Invalid write attributes specified while creating a client
        pytest.param({"WriteAttributes": ["email_verified"]}, id="write email_verified"),
        pytest.param(
            {"WriteAttributes": ["phone_number_verified"]}, id="write phone_number_verified"
        ),
        # Invalid range for token validity.
        pytest.param(_tokens(access=299, unit="seconds"), id="access 299 seconds"),
        pytest.param(_tokens(access=4, unit="minutes"), id="access 4 minutes"),
        pytest.param(_tokens(access=1441, unit="minutes"), id="access 1441 minutes"),
        pytest.param(_tokens(access=25), id="access 25, default unit"),
        pytest.param(
            {"AccessTokenValidity": 25, "TokenValidityUnits": {"RefreshToken": "days"}},
            id="access 25, unit set for another token",
        ),
        pytest.param(
            {"IdTokenValidity": 25, "TokenValidityUnits": {"RefreshToken": "days"}},
            id="id 25, unit set for another token",
        ),
        pytest.param(
            {"RefreshTokenValidity": 3651, "TokenValidityUnits": {"AccessToken": "minutes"}},
            id="refresh 3651, unit set for another token",
        ),
        pytest.param(_tokens(id_=299, unit="seconds"), id="id 299 seconds"),
        pytest.param(_tokens(id_=4, unit="minutes"), id="id 4 minutes"),
        pytest.param(_tokens(id_=1441, unit="minutes"), id="id 1441 minutes"),
        pytest.param(_tokens(id_=25), id="id 25, default unit"),
        pytest.param(_tokens(refresh=59, unit="minutes"), id="refresh 59 minutes"),
        pytest.param(_tokens(refresh=3651), id="refresh 3651, default unit"),
    ],
)
def test_user_pool_client_invalid(validator, client):
    assert list(validator.iter_errors(client))
