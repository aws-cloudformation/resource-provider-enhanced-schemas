"""Manual patch constraints on AWS::ApiGatewayV2::Api and Authorizer."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_BOOL = {"type": ["boolean", "string"]}
_STRS = {"type": "array", "items": _STR}


def _obj(**props):
    return {"type": "object", "properties": props}


SCHEMAS = {
    "api": {
        **_obj(
            Name=_STR,
            ProtocolType=_STR,
            RouteSelectionExpression=_STR,
            Body={"type": "object"},
            BodyS3Location={"type": "object"},
            CorsConfiguration={"$ref": "#/definitions/Cors"},
        ),
        "definitions": {"Cors": _obj(AllowCredentials=_BOOL, AllowOrigins=_STRS)},
    },
    "authorizer": _obj(
        AuthorizerPayloadFormatVersion=_STR,
        AuthorizerResultTtlInSeconds={"type": "integer"},
        AuthorizerType=_STR,
        AuthorizerUri=_STR,
        EnableSimpleResponses=_BOOL,
        IdentitySource={"type": "array", "items": {"type": "string"}},
    ),
}


def _http(**cors):
    return {"Name": "a", "ProtocolType": "HTTP", "CorsConfiguration": cors}


def _websocket(**props):
    base = {"Name": "a", "ProtocolType": "WEBSOCKET"}
    return {**base, "RouteSelectionExpression": "$request.body.action", **props}


def _request(**props):
    base = {"AuthorizerType": "REQUEST", "AuthorizerUri": "arn:aws:apigateway:f"}
    return {**base, "IdentitySource": ["$request.header.Authorization"], **props}


def _without(instance, key):
    return {k: v for k, v in instance.items() if k != key}


def _errors(resource, instance):
    base = json.loads(json.dumps(SCHEMAS[resource]))
    patched = apply_patches(base, _load_manual(f"aws_apigatewayv2_{resource}"))
    return list(Validator(translate_custom_keywords(patched)).iter_errors(instance))


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        ("api", {"Name": "a", "ProtocolType": "HTTP"}),
        ("api", {"Body": {"openapi": "3.0.1"}}),
        ("api", {"BodyS3Location": {"Bucket": "b", "Key": "k"}}),
        ("api", _http(AllowCredentials=True)),
        ("api", _http(AllowCredentials=True, AllowOrigins=[])),
        ("api", _http(AllowOrigins=["*"])),
        ("api", _http(AllowCredentials=False, AllowOrigins=["*"])),
        ("api", _http(AllowCredentials=True, AllowOrigins=["https://example.com"])),
        ("api", _http(AllowCredentials=True, AllowOrigins=["https://*"])),
        ("api", _websocket()),
        ("authorizer", _request(AuthorizerResultTtlInSeconds=3600)),
        ("authorizer", _without(_request(AuthorizerResultTtlInSeconds=0), "IdentitySource")),
        ("authorizer", _without(_request(), "IdentitySource")),
        ("authorizer", _request(AuthorizerResultTtlInSeconds=0, IdentitySource=[])),
        ("authorizer", _request(IdentitySource=["$request.querystring.q"])),
        ("authorizer", _request(IdentitySource=["$context.identity.sourceIp"])),
        ("authorizer", _request(IdentitySource=["$stageVariables.x"])),
        ("authorizer", _request(IdentitySource=["route.request.header.Auth"])),
        ("authorizer", _request(IdentitySource=["route.request.querystring.q"])),
        ("authorizer", _request(IdentitySource=["context.routeKey"])),
        ("authorizer", _request(IdentitySource=["stageVariables.x"])),
        ("authorizer", _request(IdentitySource=["${request.header.Authorization}"])),
        ("authorizer", _request(IdentitySource=[""])),
        ("authorizer", _request(IdentitySource=[" "])),
        ("authorizer", _request(IdentitySource=[" $request.header.Authorization"])),
        ("authorizer", _request(EnableSimpleResponses=True, AuthorizerPayloadFormatVersion="2.0")),
        ("authorizer", _request(EnableSimpleResponses=False, AuthorizerPayloadFormatVersion="1.0")),
        ("authorizer", _request(EnableSimpleResponses=True)),
        (
            "authorizer",
            {"AuthorizerType": "JWT", "IdentitySource": ["$request.header.Authorization"]},
        ),
    ],
)
def test_valid(resource, instance):
    assert _errors(resource, instance) == []


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        # Invalid API name specified
        ("api", {"ProtocolType": "HTTP"}),
        # Invalid protocol specified. Must be one of [HTTP, WEBSOCKET]
        ("api", {"Name": "a"}),
        # allow-credentials is not supported if 'allow-origin' is *
        ("api", _http(AllowCredentials=True, AllowOrigins=["*"])),
        ("api", _http(AllowCredentials="true", AllowOrigins=["https://example.com", "*"])),
        # Invalid routeSelectionExpression
        ("api", _without(_websocket(), "RouteSelectionExpression")),
        # Cors is not supported for WEBSOCKET protocolType
        ("api", _websocket(CorsConfiguration={"AllowOrigins": ["*"]})),
        ("api", _websocket(CorsConfiguration={})),
        # Authorizer result TTL outside allowable range. TTL must be between 0 and 3600
        # seconds.
        ("authorizer", _request(AuthorizerResultTtlInSeconds=-1)),
        ("authorizer", _request(AuthorizerResultTtlInSeconds=3601)),
        # Identity source must be set if authorizer caching is enabled (TTL is greater than 0)
        ("authorizer", _request(AuthorizerResultTtlInSeconds=1, IdentitySource=[])),
        ("authorizer", _without(_request(AuthorizerResultTtlInSeconds=300), "IdentitySource")),
        # Invalid identity source expression: header.Authorization. The source must be a
        # request header, request querystring, stage variable or context parameter
        ("authorizer", _request(IdentitySource=["header.Authorization"])),
        ("authorizer", _request(IdentitySource=["request.header.Authorization"])),
        ("authorizer", _request(IdentitySource=["method.request.header.Authorization"])),
        # AuthorizerUri is a required field in an Authorizer
        ("authorizer", _without(_request(), "AuthorizerUri")),
        # EnableSimpleResponses can only be set for AuthorizerPayloadFormatVersion "2.0".
        (
            "authorizer",
            _request(EnableSimpleResponses="true", AuthorizerPayloadFormatVersion="1.0"),
        ),
    ],
)
def test_invalid(resource, instance):
    assert _errors(resource, instance)
