"""Manual patch constraints on AWS::ApiGatewayV2::Integration."""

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


SCHEMAS = {
    "integration": {
        **_obj(
            ConnectionId=_STR,
            ConnectionType=_STR,
            IntegrationMethod=_STR,
            IntegrationSubtype=_STR,
            IntegrationType=_STR,
            PayloadFormatVersion=_STR,
            RequestParameters={"type": "object"},
            ResponseParameters={
                "type": "object",
                "additionalProperties": _obj(
                    ResponseParameters={
                        "type": "array",
                        "items": {"$ref": "#/definitions/ResponseParameter"},
                    }
                ),
            },
            TimeoutInMillis={"type": "integer"},
        ),
        "definitions": {"ResponseParameter": _obj(Destination=_STR, Source=_STR)},
    }
}


def _http_proxy(**props):
    return {"IntegrationType": "HTTP_PROXY", "IntegrationMethod": "GET", **props}


def _response(status, destination):
    mapping = {"Destination": destination, "Source": "x"}
    return _http_proxy(ResponseParameters={status: {"ResponseParameters": [mapping]}})


def _errors(resource, instance):
    base = json.loads(json.dumps(SCHEMAS[resource]))
    patched = apply_patches(base, _load_manual(f"aws_apigatewayv2_{resource}"))
    return list(Validator(translate_custom_keywords(patched)).iter_errors(instance))


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        ("integration", _http_proxy()),
        ("integration", _http_proxy(PayloadFormatVersion="1.0")),
        ("integration", _http_proxy(TimeoutInMillis=50)),
        ("integration", _http_proxy(TimeoutInMillis=30000)),
        ("integration", _http_proxy(ConnectionType="INTERNET")),
        ("integration", _http_proxy(ConnectionType="VPC_LINK", ConnectionId="abc123")),
        ("integration", _http_proxy(ConnectionId="")),
        ("integration", _http_proxy(ConnectionId=" ")),
        ("integration", _http_proxy(ConnectionType="INTERNET", ConnectionId=" ")),
        ("integration", _http_proxy(RequestParameters={"append:header.x": "y"})),
        ("integration", _http_proxy(RequestParameters={"overwrite:querystring.q": "y"})),
        ("integration", _http_proxy(RequestParameters={"remove:header.x": "y"})),
        ("integration", _http_proxy(RequestParameters={"overwrite:path": "/p"})),
        ("integration", _http_proxy(RequestParameters={"integration.request.header.x": "'y'"})),
        ("integration", _response("200", "append:header.x")),
        ("integration", _response("599", "remove:header.x")),
        ("integration", _response("200", "overwrite:statuscode")),
        ("integration", _response("200", "Overwrite:header.x")),
        ("integration", _response("200", "overwrite:StatusCode")),
        ("integration", _response("200", "overwrite:Header.x")),
        ("integration", _http_proxy(RequestParameters={"Append:header.x": "y"})),
        ("integration", _http_proxy(RequestParameters={"Overwrite:Path": "/p"})),
        ("integration", {"IntegrationType": "MOCK"}),
        ("integration", {"IntegrationType": "AWS_PROXY", "PayloadFormatVersion": "2.0"}),
        (
            "integration",
            {
                "IntegrationType": "AWS_PROXY",
                "IntegrationSubtype": "SQS-SendMessage",
                "RequestParameters": {"QueueUrl": "x"},
            },
        ),
    ],
)
def test_valid(resource, instance):
    assert _errors(resource, instance) == []


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        # HttpMethod parameter method must be specified for integrationType HTTPPROXY
        ("integration", {"IntegrationType": "HTTP_PROXY"}),
        # PayloadFormatVersion 2.0 is not supported for integration of type HTTP_PROXY
        ("integration", _http_proxy(PayloadFormatVersion="2.0")),
        # Timeout should be between 50 ms and 30000 ms
        ("integration", _http_proxy(TimeoutInMillis=49)),
        # ConnectionId must be set to vpcLinkId for ConnectionType VPC_LINK
        ("integration", _http_proxy(ConnectionType="VPC_LINK")),
        # INTERNET ConnectionType does not support connection ids.
        ("integration", _http_proxy(ConnectionType="INTERNET", ConnectionId="abc123")),
        ("integration", _http_proxy(ConnectionId="abc123")),
        # Invalid mapping expression specified: Validation Result: warnings : [], errors :
        # [Invalid Request Actioned Parameter destination specified: badaction:header.x]
        ("integration", _http_proxy(RequestParameters={"badaction:header.x": "y"})),
        ("integration", _http_proxy(RequestParameters={"overwrite:body.x": "y"})),
        ("integration", _http_proxy(RequestParameters={"header.x": "y"})),
        # Invalid mapping expression specified: Validation Result: warnings : [], errors :
        # [Invalid Response Actioned Parameter destination specified: badaction:header.x]
        ("integration", _response("200", "badaction:header.x")),
        ("integration", _response("200", "overwrite:body.x")),
        ("integration", _response("200", "header.x")),
        # Invalid mapping expression specified: Validation Result: warnings : [], errors :
        # [Status Code 199 is not valid.]
        ("integration", _response("199", "append:header.x")),
        ("integration", _response("600", "append:header.x")),
        ("integration", _response("0200", "append:header.x")),
        ("integration", _response(" 200", "append:header.x")),
        ("integration", _response("2XX", "append:header.x")),
    ],
)
def test_invalid(resource, instance):
    assert _errors(resource, instance)
