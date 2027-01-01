"""Manual patch constraints on AWS::Cognito::UserPoolIdentityProvider."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}


def _obj(**props):
    return {"type": "object", "properties": props}


BASE = {
    "type": "object",
    "properties": {
        "ProviderDetails": {"type": "object", "patternProperties": {"^.*$": _STR}},
        "ProviderName": _STR,
        "ProviderType": _STR,
    },
}

SOCIAL = {"client_id": "x", "client_secret": "y", "authorize_scopes": "email"}
OIDC = {
    "client_id": "x",
    "authorize_scopes": "openid",
    "oidc_issuer": "https://accounts.google.com",
    "attributes_request_method": "GET",
}
FILE = "<EntityDescriptor/>"
URL = "https://example.com/metadata.xml"


def _idp(type_, name, **details):
    return {"ProviderType": type_, "ProviderName": name, "ProviderDetails": details}


def _without(details, key):
    return {k: v for k, v in details.items() if k != key}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_cognito_userpoolidentityprovider")
    )
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "provider",
    [
        *[
            pytest.param(_idp(name, name, **SOCIAL), id=name)
            for name in ("Facebook", "Google", "LoginWithAmazon", "SignInWithApple")
        ],
        pytest.param(_idp("OIDC", "corp", **OIDC), id="OIDC without a client secret"),
        pytest.param(
            _idp("OIDC", "corp", **{**OIDC, "attributes_request_method": "POST"}), id="OIDC POST"
        ),
        pytest.param(_idp("SAML", "corp", MetadataFile=FILE), id="SAML file"),
        pytest.param(_idp("SAML", "corp", MetadataURL=URL), id="SAML URL"),
        pytest.param(
            _idp("SAML", "corp", MetadataFile=FILE, MetadataURL=""), id="SAML file and empty URL"
        ),
        pytest.param(
            _idp("SAML", "corp", MetadataFile=FILE, MetadataURL=" "), id="SAML file and blank URL"
        ),
        pytest.param(
            _idp("SAML", "corp", MetadataFile="", MetadataURL=URL), id="SAML URL and empty file"
        ),
        pytest.param(
            _idp("SAML", "corp", MetadataFile=" ", MetadataURL=URL), id="SAML URL and blank file"
        ),
        pytest.param(
            _idp("OIDC", "corp", **{**OIDC, "oidc_issuer": "HTTPS://example.com"}),
            id="OIDC upper case issuer scheme",
        ),
    ],
)
def test_identity_provider_valid(validator, provider):
    assert list(validator.iter_errors(provider)) == []


@pytest.mark.parametrize(
    "provider",
    [
        # Provider MyGoogle cannot be of type Google.
        *[
            pytest.param(_idp(name, f"My{name}", **SOCIAL), id=f"{name} name")
            for name in ("Facebook", "Google", "LoginWithAmazon", "SignInWithApple")
        ],
        # clientId, clientSecret and authorizeScopes are all required idp details.
        *[
            pytest.param(_idp("Google", "Google", **_without(SOCIAL, key)), id=f"Google no {key}")
            for key in SOCIAL
        ],
        # clientId, authorizeScopes, oidcIssuer and attributesRequestMethod are all required idp
        # details.
        *[
            pytest.param(_idp("OIDC", "corp", **_without(OIDC, key)), id=f"OIDC no {key}")
            for key in OIDC
        ],
        # Value 'PUT' at 'providerConfiguration.oidcConfig.attributesRequestMethod' failed to
        # satisfy constraint: Member must satisfy enum value set: [POST, GET]
        *[
            pytest.param(
                _idp("OIDC", "corp", **{**OIDC, "attributes_request_method": method}),
                id=f"OIDC {method}",
            )
            for method in ("PUT", "get")
        ],
        # Endpoint must start with https://
        pytest.param(
            _idp("OIDC", "corp", **{**OIDC, "oidc_issuer": "http://example.com"}), id="http issuer"
        ),
        # At least one of the MetadataURL or MetadataFile should be provided.
        pytest.param(_idp("SAML", "corp", IDPSignout="true"), id="SAML without metadata"),
        # Only one of the MetadataURL or MetadataFile should be provided.
        pytest.param(
            _idp("SAML", "corp", MetadataFile=FILE, MetadataURL=URL), id="SAML file and URL"
        ),
    ],
)
def test_identity_provider_invalid(validator, provider):
    assert list(validator.iter_errors(provider))
