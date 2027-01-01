"""Manual patch constraints on AWS::ApiGateway::Method."""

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


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _map(item):
    return {
        "type": "object",
        "patternProperties": {"[a-zA-Z0-9]+": item},
        "additionalProperties": False,
    }


# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "AuthorizationScopes": _list(_STR),
        "AuthorizationType": _STR,
        "AuthorizerId": _STR,
        "HttpMethod": _STR,
        "Integration": {"$ref": "#/definitions/Integration"},
        "RequestParameters": _map({"type": ["boolean", "string"]}),
    },
    "definitions": {
        "Integration": _obj(
            CacheKeyParameters=_list(_STR),
            ConnectionId=_STR,
            ConnectionType=_STR,
            Credentials=_STR,
            IntegrationHttpMethod=_STR,
            RequestParameters=_map(_STR),
            Type=_STR,
            Uri=_STR,
        ),
    },
}

FUNCTION = "arn:aws:lambda:us-east-1:123456789012:function:f"
LAMBDA_URI = f"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/{FUNCTION}/invocations"
LAMBDA = {"Type": "AWS_PROXY", "IntegrationHttpMethod": "POST", "Uri": LAMBDA_URI}
HTTP = {"Type": "HTTP_PROXY", "IntegrationHttpMethod": "GET", "Uri": "https://example.com"}


def _integration(base, *drop, **props):
    merged = {**base, **props}
    return {"Integration": {k: v for k, v in merged.items() if k not in drop}}


def _cache_key(name):
    return _integration({"Type": "MOCK"}, CacheKeyParameters=[name])


def _request_parameter(value):
    return _integration({"Type": "MOCK"}, RequestParameters={"integration.request.header.a": value})


@pytest.fixture(scope="module")
def method():
    return _validator(BASE, "aws_apigateway_method")


@pytest.mark.parametrize(
    "props",
    [
        *[
            pytest.param({"HttpMethod": verb}, id=verb)
            for verb in ("ANY", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT")
        ],
        *[
            pytest.param(_integration(HTTP, IntegrationHttpMethod=verb), id=f"backend {verb}")
            for verb in ("ANY", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "get")
        ],
        pytest.param(_integration({"Uri": "not-a-url"}), id="integration without a type"),
        pytest.param({"AuthorizationScopes": ["a/b"]}, id="scopes without an authorization type"),
        pytest.param(_integration({"Type": "MOCK"}), id="MOCK"),
        *[
            pytest.param(
                _integration({"Type": "MOCK"}, IntegrationHttpMethod=verb), id=f"MOCK {verb!r}"
            )
            for verb in ("", " ", "FOO")
        ],
        *[
            pytest.param(_integration(HTTP, Credentials=value), id=f"credentials {value!r}")
            for value in (
                "",
                " arn:aws:iam::123456789012:role/r",
                "ARN:aws:iam::123456789012:role/r",
            )
        ],
        pytest.param(_integration(LAMBDA), id="AWS_PROXY"),
        pytest.param(
            _integration(
                LAMBDA, Type="AWS", Uri="arn:aws:apigateway:us-east-1:dynamodb:action/ListTables"
            ),
            id="AWS action",
        ),
        pytest.param(_integration(HTTP), id="HTTP_PROXY"),
        pytest.param(_integration(HTTP, Type="HTTP", Uri="http://example.com/a"), id="HTTP"),
        pytest.param(_integration(HTTP, ConnectionType="INTERNET"), id="INTERNET"),
        pytest.param(
            _integration(
                HTTP, ConnectionType="VPC_LINK", ConnectionId="${stageVariables.vpcLinkId}"
            ),
            id="VPC_LINK with a stage variable",
        ),
        pytest.param(
            _integration(LAMBDA, Credentials="arn:aws:iam::*:user/*"), id="caller credentials"
        ),
        pytest.param(_integration({"Type": "MOCK"}, Credentials=""), id="empty credentials"),
        *[
            pytest.param(_request_parameter(value), id=f"request parameter {value}")
            for value in (
                "'static'",
                "''",
                "context.requestId",
                "stageVariables.v",
                "method.request.header.D",
            )
        ],
        pytest.param(
            {
                "RequestParameters": {
                    "method.request.header.D": False,
                    "method.request.path.p": True,
                    "method.request.querystring.q": True,
                }
            },
            id="method request parameters",
        ),
        pytest.param(
            {
                **_cache_key("method.request.querystring.q"),
                "RequestParameters": {"method.request.querystring.q": False},
            },
            id="declared cache key",
        ),
        pytest.param(_cache_key("integration.request.header.a"), id="integration cache key"),
        pytest.param({"AuthorizationType": "NONE"}, id="no authorization"),
        pytest.param(
            {"AuthorizationType": "AWS_IAM", "AuthorizationScopes": []}, id="empty scopes"
        ),
        pytest.param({"AuthorizationType": "CUSTOM", "AuthorizerId": "a"}, id="CUSTOM"),
        pytest.param(
            {
                "AuthorizationType": "COGNITO_USER_POOLS",
                "AuthorizerId": "a",
                "AuthorizationScopes": ["a/b"],
            },
            id="COGNITO_USER_POOLS with scopes",
        ),
    ],
)
def test_method_valid(method, props):
    assert list(method.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid HttpMethod specified. Valid options are GET,PUT,POST,DELETE,PATCH,OPTIONS,HEAD,ANY
        pytest.param({"HttpMethod": "FOO"}, id="unknown verb"),
        *[
            pytest.param(
                _integration(base, Type=kind, IntegrationHttpMethod=verb), id=f"{kind} {verb!r}"
            )
            for kind, base in (
                ("AWS", LAMBDA),
                ("AWS_PROXY", LAMBDA),
                ("HTTP", HTTP),
                ("HTTP_PROXY", HTTP),
            )
            for verb in ("", "FOO")
        ],
        # Invalid Method identifier specified
        pytest.param({"HttpMethod": "get"}, id="lower-case verb"),
        # Enumeration value for HttpMethod must be non-empty
        *[
            pytest.param(
                _integration(base, "IntegrationHttpMethod", Type=kind),
                id=f"{kind} without IntegrationHttpMethod",
            )
            for kind, base in (
                ("AWS", LAMBDA),
                ("AWS_PROXY", LAMBDA),
                ("HTTP", HTTP),
                ("HTTP_PROXY", HTTP),
            )
        ],
        # AWS ARN for integration must contain path or action
        pytest.param(_integration(LAMBDA, Type="AWS", Uri=FUNCTION), id="AWS with a function ARN"),
        pytest.param(_integration(LAMBDA, Uri=FUNCTION), id="AWS_PROXY with a function ARN"),
        # Invalid HTTP endpoint specified for URI
        pytest.param(_integration(HTTP, Type="HTTP", Uri="not-a-url"), id="HTTP without scheme"),
        pytest.param(_integration(HTTP, Uri="example.com/a"), id="HTTP_PROXY without scheme"),
        # Invalid ARN specified in the request
        pytest.param(_integration({"Type": "MOCK"}, Credentials="notanarn"), id="credentials"),
        # Invalid mapping expression specified: Validation Result: warnings : [], errors :
        # [Invalid mapping expression specified: notquoted]
        pytest.param(_request_parameter("notquoted"), id="unquoted request parameter"),
        pytest.param(_request_parameter("$context.requestId"), id="request parameter $context"),
        # ConnectionId should be set to the vpcLinkId or stage variable on connection type VPC_LINK
        pytest.param(
            _integration(HTTP, ConnectionType="VPC_LINK"), id="VPC_LINK without ConnectionId"
        ),
        # Invalid mapping expression specified: Validation Result: warnings : [], errors :
        # [Invalid mapping expression specified: method.request.foo.bar]
        pytest.param(
            {"RequestParameters": {"method.request.foo.bar": True}}, id="unknown parameter location"
        ),
        pytest.param(
            {"RequestParameters": {"method.request.multivaluequerystring.q": True}},
            id="multi-value parameter location",
        ),
        # Invalid cache key parameter specified
        pytest.param(_cache_key("method.request.querystring.q"), id="undeclared cache key"),
        # Invalid authorizer ID specified. Setting the authorization type to CUSTOM or
        # COGNITO_USER_POOLS requires a valid authorizer.
        *[
            pytest.param({"AuthorizationType": kind}, id=f"{kind} without AuthorizerId")
            for kind in ("CUSTOM", "COGNITO_USER_POOLS")
        ],
        # Invalid Method authorization type specified. Authorization Scopes are only valid for
        # COGNITO_USER_POOLS and JWT authorization types
        *[
            pytest.param(
                {"AuthorizationType": kind, "AuthorizerId": "a", "AuthorizationScopes": ["a/b"]},
                id=f"{kind} with scopes",
            )
            for kind in ("AWS_IAM", "CUSTOM", "NONE")
        ],
    ],
)
def test_method_invalid(method, props):
    assert list(method.iter_errors(props))
