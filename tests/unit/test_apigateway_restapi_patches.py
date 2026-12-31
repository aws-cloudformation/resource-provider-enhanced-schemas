"""Manual patch constraints on AWS::ApiGateway::RestApi, Model, GatewayResponse,
DocumentationPart, VpcLink and DomainName."""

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


# ----------------------------------------------------------------- RestApi

REST_API = {
    "type": "object",
    "properties": {
        "EndpointConfiguration": {"$ref": "#/definitions/EndpointConfiguration"},
        "MinimumCompressionSize": _INT,
    },
    "definitions": {"EndpointConfiguration": _obj(Types=_list(_STR), VpcEndpointIds=_list(_STR))},
}


def _endpoint(*types, **props):
    return {"EndpointConfiguration": {"Types": list(types), **props}}


@pytest.fixture(scope="module")
def rest_api():
    return _validator(REST_API, "aws_apigateway_restapi")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({}, id="empty"),
        pytest.param({"MinimumCompressionSize": 0}, id="lowest compression size"),
        pytest.param({"MinimumCompressionSize": 10485760}, id="highest compression size"),
        pytest.param(_endpoint("EDGE"), id="EDGE"),
        pytest.param(_endpoint("REGIONAL", VpcEndpointIds=[]), id="empty VPC endpoint list"),
        pytest.param(_endpoint("PRIVATE", VpcEndpointIds=["vpce-1"]), id="PRIVATE"),
    ],
)
def test_rest_api_valid(rest_api, props):
    assert list(rest_api.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid minimum compression size, must be between 0 and 10485760
        pytest.param({"MinimumCompressionSize": -1}, id="negative compression size"),
        pytest.param({"MinimumCompressionSize": 10485761}, id="compression size too high"),
        # Cannot create a RestApi with multiple Endpoint Types.
        pytest.param(_endpoint("EDGE", "REGIONAL"), id="two endpoint types"),
        # REGIONAL Configuration and EDGE Configuration cannot be both DISABLED.
        pytest.param(_endpoint(), id="no endpoint type"),
        # VPCEndpoints can only be specified with PRIVATE apis.
        pytest.param(_endpoint("REGIONAL", VpcEndpointIds=["vpce-1"]), id="REGIONAL with VPCE"),
        pytest.param(_endpoint("EDGE", VpcEndpointIds=["vpce-1"]), id="EDGE with VPCE"),
    ],
)
def test_rest_api_invalid(rest_api, props):
    assert list(rest_api.iter_errors(props))


# ------------------------------------------------------------------- Model

MODEL = _obj(ContentType=_STR, Name=_STR, Schema={"type": ["object", "string"]})


@pytest.fixture(scope="module")
def model():
    return _validator(MODEL, "aws_apigateway_model")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({}, id="empty"),
        pytest.param({"Name": "9m"}, id="name"),
        pytest.param({"Name": "", "ContentType": ""}, id="empty strings"),
        *[
            pytest.param({"ContentType": value}, id=value)
            for value in (
                "application/json",
                "application/vnd.a+xml",
                "application/json; charset=utf-8",
                "$default",
            )
        ],
        *[
            pytest.param({"Schema": {"type": value}}, id=f"type {value}")
            for value in ("array", "boolean", "integer", "null", "number", "object", "string")
        ],
        pytest.param({"Schema": {"type": ["string", "null"]}}, id="list of types"),
        pytest.param({"Schema": {}}, id="schema without type"),
        pytest.param({"Schema": '{"type": "object"}'}, id="schema as a string"),
    ],
)
def test_model_valid(model, props):
    assert list(model.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Model name must be alphanumeric: m-4
        pytest.param({"Name": "m-4"}, id="hyphen in name"),
        pytest.param({"Name": "m_4"}, id="underscore in name"),
        # Validation Result: warnings : [], errors : [Invalid content type specified:
        # notacontenttype]
        pytest.param({"ContentType": "notacontenttype"}, id="content type"),
        # Invalid model specified: Validation Result: warnings : [], errors : [Invalid model
        # schema specified]
        pytest.param({"Schema": {"type": "not-a-real-type"}}, id="unknown type"),
        pytest.param({"Schema": {"type": "Object"}}, id="upper-case type"),
    ],
)
def test_model_invalid(model, props):
    assert list(model.iter_errors(props))


# --------------------------------------------------------- GatewayResponse


@pytest.mark.parametrize(
    "status_code, valid",
    [
        ("", True),
        ("100", True),
        ("404", True),
        ("599", True),
        # Value '999' at 'putGatewayResponseInput.statusCode' failed to satisfy constraint:
        # Member must satisfy regular expression pattern: [1-5]\\d\\d
        ("999", False),
    ],
)
def test_gateway_response_status_code(status_code, valid):
    validator = _validator(_obj(StatusCode=_STR), "aws_apigateway_gatewayresponse")
    assert validator.is_valid({"StatusCode": status_code}) is valid


# ------------------------------------------------------- DocumentationPart

DOCUMENTATION_PART = {
    "type": "object",
    "properties": {"Location": {"$ref": "#/definitions/Location"}},
    "definitions": {
        "Location": _obj(Method=_STR, Name=_STR, Path=_STR, StatusCode=_STR, Type=_STR)
    },
}


@pytest.mark.parametrize(
    "location, valid",
    [
        pytest.param({"Type": "API"}, True, id="API"),
        pytest.param({"Path": "/a"}, True, id="without a type"),
        pytest.param(
            {"Type": "API", "Path": "", "Method": "", "StatusCode": "", "Name": ""},
            True,
            id="API with empty strings",
        ),
        pytest.param({"Type": "METHOD", "Path": "/a", "Method": "GET"}, True, id="METHOD"),
        # Location type: API cannot have path, method, statusCode or name defined.
        pytest.param({"Type": "API", "Path": "/a"}, False, id="API with Path"),
        pytest.param({"Type": "API", "Method": "GET"}, False, id="API with Method"),
        pytest.param({"Type": "API", "StatusCode": "200"}, False, id="API with StatusCode"),
        pytest.param({"Type": "API", "Name": "n"}, False, id="API with Name"),
    ],
)
def test_documentation_part_location(location, valid):
    validator = _validator(DOCUMENTATION_PART, "aws_apigateway_documentationpart")
    assert validator.is_valid({"Location": location}) is valid


# ----------------------------------------------------------------- VpcLink

NLB = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/a/1111111111111111"


@pytest.mark.parametrize(
    "targets, valid",
    [
        pytest.param([NLB], True, id="one target"),
        # More than one target arn specified for vpc link.
        pytest.param([NLB, NLB.replace("net/a", "net/b")], False, id="two targets"),
        pytest.param([NLB, NLB], False, id="same target twice"),
    ],
)
def test_vpc_link_targets(targets, valid):
    validator = _validator(_obj(TargetArns=_list(_STR)), "aws_apigateway_vpclink")
    assert validator.is_valid({"TargetArns": targets}) is valid


# -------------------------------------------------------------- DomainName

DOMAIN_NAME = _obj(
    CertificateArn=_STR,
    EndpointConfiguration=_obj(Types=_list(_STR)),
    MutualTlsAuthentication=_obj(TruststoreUri=_STR),
    RegionalCertificateArn=_STR,
    SecurityPolicy=_STR,
)
CERT = "arn:aws:acm:us-east-1:123456789012:certificate/11111111-2222-3333-4444-555555555555"
MTLS = {
    **_endpoint("REGIONAL"),
    "RegionalCertificateArn": CERT,
    "MutualTlsAuthentication": {"TruststoreUri": "s3://b/k"},
}


@pytest.fixture(scope="module")
def domain_name():
    return _validator(DOMAIN_NAME, "aws_apigateway_domainname")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({**_endpoint("EDGE"), "CertificateArn": CERT}, id="EDGE"),
        pytest.param({**_endpoint("REGIONAL"), "RegionalCertificateArn": CERT}, id="REGIONAL"),
        pytest.param({**MTLS, "SecurityPolicy": "TLS_1_2"}, id="mutual TLS"),
        pytest.param({**MTLS, "MutualTlsAuthentication": {}}, id="empty mutual TLS"),
        *[
            pytest.param({**endpoint, "RegionalCertificateArn": CERT, "CertificateArn": CERT}, id=i)
            for i, endpoint in (
                ("both certificates, no endpoint configuration", {}),
                ("both certificates, no types", {"EndpointConfiguration": {}}),
                ("both certificates, empty types", _endpoint()),
                ("both certificates, both types", _endpoint("EDGE", "REGIONAL")),
                ("both certificates, EDGE twice", _endpoint("EDGE", "EDGE")),
                ("both certificates, REGIONAL twice", _endpoint("REGIONAL", "REGIONAL")),
            )
        ],
    ],
)
def test_domain_name_valid(domain_name, props):
    assert list(domain_name.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid request provided: Cannot import certificates for REGIONAL while EDGE is active.
        pytest.param({**_endpoint("EDGE"), "RegionalCertificateArn": CERT}, id="EDGE"),
        # Invalid request provided: Cannot import certificates for EDGE while REGIONAL is active.
        pytest.param({**_endpoint("REGIONAL"), "CertificateArn": CERT}, id="REGIONAL"),
        # Invalid request provided: Mutual TLS authentication is only supported with TLS 1.2.
        pytest.param({**MTLS, "SecurityPolicy": "TLS_1_0"}, id="mutual TLS with TLS 1.0"),
    ],
)
def test_domain_name_invalid(domain_name, props):
    assert list(domain_name.iter_errors(props))
