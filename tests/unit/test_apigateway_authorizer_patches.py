"""Manual patch constraints on AWS::ApiGateway::Authorizer."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


# The properties the patches touch, typed as in the registry schema.
BASE = _obj(
    AuthorizerResultTtlInSeconds=_INT,
    AuthorizerUri=_STR,
    IdentitySource=_STR,
    ProviderARNs=_list(_STR),
    Type=_STR,
)

FUNCTION = "arn:aws:lambda:us-east-1:123456789012:function:f"
URI = f"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/{FUNCTION}/invocations"
SOURCE = "method.request.header.Auth"
TOKEN = {"Type": "TOKEN", "AuthorizerUri": URI, "IdentitySource": SOURCE}
REQUEST = {"Type": "REQUEST", "AuthorizerUri": URI, "IdentitySource": SOURCE}
COGNITO = {
    "Type": "COGNITO_USER_POOLS",
    "IdentitySource": SOURCE,
    "ProviderARNs": ["arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_abc123"],
}


def _with(base, *drop, **props):
    merged = {**base, **props}
    return {k: v for k, v in merged.items() if k not in drop}


@pytest.fixture(scope="module")
def authorizer():
    return _validator(BASE, "aws_apigateway_authorizer")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({"IdentitySource": "Authorization"}, id="without a type"),
        pytest.param({"Type": "JWT", "IdentitySource": "Authorization"}, id="another type"),
        *[
            pytest.param(_with(base, IdentitySource=source), id=f"{base['Type']} {source!r}")
            for base, source in (
                (TOKEN, "method.request.multivalueheader.Auth"),
                (COGNITO, "method.request.multivalueheader.Auth"),
                (REQUEST, "method.request.multivalueheader.Auth"),
                (REQUEST, "method.request.multivaluequerystring.q"),
                (REQUEST, " method.request.header.Auth"),
                (REQUEST, "\tmethod.request.header.Auth"),
                (REQUEST, "\nmethod.request.header.Auth"),
                (REQUEST, " "),
            )
        ],
        pytest.param(TOKEN, id="TOKEN"),
        pytest.param(REQUEST, id="REQUEST"),
        pytest.param(COGNITO, id="COGNITO_USER_POOLS"),
        pytest.param(
            _with(TOKEN, AuthorizerUri=URI.replace(":f/", ":${stageVariables.fn}/")),
            id="stage variable in the URI",
        ),
        pytest.param(
            _with(
                REQUEST,
                IdentitySource="method.request.header.Auth, method.request.querystring.q,"
                "context.httpMethod,stageVariables.v",
            ),
            id="REQUEST with four identity sources",
        ),
        pytest.param(
            _with(REQUEST, "IdentitySource", AuthorizerResultTtlInSeconds=0),
            id="REQUEST without caching",
        ),
        pytest.param(
            _with(REQUEST, IdentitySource="", AuthorizerResultTtlInSeconds=0),
            id="REQUEST with an empty identity source",
        ),
    ],
)
def test_authorizer_valid(authorizer, props):
    assert list(authorizer.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid Authorizer URI: arn:aws:lambda:us-east-1:123456789012:function:f. Authorizer URI
        # should be a valid API Gateway ARN that represents a Lambda function invocation.
        pytest.param(_with(TOKEN, AuthorizerUri=FUNCTION), id="TOKEN with a function ARN"),
        pytest.param(_with(REQUEST, AuthorizerUri=FUNCTION), id="REQUEST with a function ARN"),
        # AuthorizerUri cannot be empty
        pytest.param(_with(TOKEN, "AuthorizerUri"), id="TOKEN without a URI"),
        pytest.param(_with(REQUEST, "AuthorizerUri"), id="REQUEST without a URI"),
        # IdentitySource cannot be empty
        pytest.param(_with(TOKEN, "IdentitySource"), id="TOKEN without an identity source"),
        pytest.param(
            _with(COGNITO, "IdentitySource"), id="COGNITO_USER_POOLS without an identity source"
        ),
        # Invalid token source expression: Authorization. The source must be a method request
        # header, matching 'method.request.header.[a-zA-Z0-9._-]+'
        pytest.param(_with(TOKEN, IdentitySource="Authorization"), id="TOKEN bare header"),
        pytest.param(
            _with(COGNITO, IdentitySource="Authorization"), id="COGNITO_USER_POOLS bare header"
        ),
        # Invalid request identity source expression: header.Auth. The sources must be separated
        # by comma, and each source must be either a method request parameter, matching
        # 'method.request.querystring|header.[a-zA-Z0-9._-]+', or a stage variable, ...
        pytest.param(_with(REQUEST, IdentitySource="header.Auth"), id="REQUEST identity source"),
        pytest.param(
            _with(REQUEST, IdentitySource="method.request.path.id"), id="REQUEST path parameter"
        ),
        pytest.param(
            _with(TOKEN, IdentitySource=" method.request.header.Auth"), id="TOKEN leading space"
        ),
        # ProviderARNs cannot be empty
        pytest.param(_with(COGNITO, "ProviderARNs"), id="COGNITO_USER_POOLS without a user pool"),
    ],
)
def test_authorizer_invalid(authorizer, props):
    assert list(authorizer.iter_errors(props))
