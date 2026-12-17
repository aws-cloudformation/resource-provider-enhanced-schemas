"""Manual patch constraints on AWS::ElasticLoadBalancingV2::TargetGroup properties."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

STRING = {"type": "string"}

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "HealthCheckEnabled": {"type": "boolean"},
        "HealthCheckIntervalSeconds": {"type": "integer"},
        "HealthCheckPath": STRING,
        "HealthCheckPort": STRING,
        "HealthCheckProtocol": STRING,
        "IpAddressType": STRING,
        "Matcher": {"$ref": "#/definitions/Matcher"},
        "Name": STRING,
        "Protocol": STRING,
        "ProtocolVersion": STRING,
        "TargetControlPort": {"type": "integer"},
        "TargetType": STRING,
        "Targets": {"type": "array", "items": {"type": "object", "properties": {"Id": STRING}}},
        "UnhealthyThresholdCount": {"type": "integer"},
    },
    "definitions": {
        "Matcher": {"type": "object", "properties": {"GrpcCode": STRING, "HttpCode": STRING}},
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_elasticloadbalancingv2_targetgroup")
    )
    return Validator(translate_custom_keywords(patched))


def _http(**props):
    return {"Protocol": "HTTP", **props}


def _tcp(**props):
    return {"Protocol": "TCP", **props}


LAMBDA_ARN = "arn:aws:lambda:us-east-1:123456789012:function:"


@pytest.mark.parametrize(
    "tg",
    [
        _http(),
        _http(Name="cdkpf-tg-name-boundary-32-chars1"),
        _http(Name="a--b"),
        _http(HealthCheckPath="/health?x=1&y=%20"),
        _http(HealthCheckPort="1"),
        _http(HealthCheckPort="65535"),
        _http(HealthCheckPort="traffic-port"),
        _http(ProtocolVersion="GRPC", Matcher={"GrpcCode": "0-99"}),
        _http(ProtocolVersion="http2"),
        _http(HealthCheckProtocol="HTTPS"),
        _http(Matcher={"HttpCode": "200-499"}),
        _http(Matcher={"HttpCode": "200, 202"}),
        _http(Matcher={"GrpcCode": "0"}),
        _tcp(HealthCheckProtocol="TCP"),
        _tcp(HealthCheckProtocol="HTTP", HealthCheckPath="/h", Matcher={"HttpCode": "200-599"}),
        _http(
            TargetType="instance", HealthCheckEnabled=True, Targets=[{"Id": "i-0123456789abcdef0"}]
        ),
        {
            "TargetType": "lambda",
            "HealthCheckEnabled": False,
            "Targets": [{"Id": LAMBDA_ARN + "a"}],
        },
        _tcp(TargetType="alb", Targets=[{"Id": "arn:aws:elasticloadbalancing:..."}]),
        _tcp(TargetType="ip", IpAddressType="ipv6", Targets=[{"Id": "2600:1f18::1"}]),
        _http(TargetType="ip", Targets=[{"Id": "10.0.1.5"}]),
        _http(TargetType="instance", TargetControlPort=8080),
    ],
)
def test_accepts(validator, tg):
    assert list(validator.iter_errors(tg)) == []


@pytest.mark.parametrize(
    "tg",
    [
        # Target group name '...' cannot be longer than '32' characters
        _http(Name="a" * 33),
        # Member must satisfy regular expression pattern: (?!^-)(?!.*-$)^[A-Za-z0-9-]+$
        _http(Name="-aaaa-"),
        # Health check path 'health' must begin with a '/' character and can only contain printable ASCII ...
        _http(HealthCheckPath="health"),
        _http(HealthCheckPath="/a b"),
        # Health check port '65536' must be within '1-65535' or 'traffic-port'
        _http(HealthCheckPort="65536"),
        _http(HealthCheckPort="0"),
        _http(HealthCheckPort="traffic_port"),
        # Target group protocol version 'HTTP/2' must be one of '[HTTP2, HTTP1, GRPC]'
        _http(ProtocolVersion="HTTP/2"),
        # Health check protocol 'UDP' must be one of 'HTTP, HTTPS, TCP'
        _tcp(HealthCheckProtocol="UDP"),
        # Health check protocol 'TCP' must be one of 'HTTP, HTTPS'
        _http(HealthCheckProtocol="TCP"),
        # Health check matcher HTTP code '599' must be within '200-499' inclusive
        _http(Matcher={"HttpCode": "200-599"}),
        # Health check matcher GRPC code '120' must be within '0-99' inclusive
        _http(ProtocolVersion="GRPC", Matcher={"GrpcCode": "120"}),
        # Health check matcher HTTP code cannot be empty
        _http(ProtocolVersion="HTTP1", Matcher={"GrpcCode": "0"}),
        # Health check paths are not supported for TCP health checks
        _tcp(HealthCheckPath="/h"),
        _tcp(HealthCheckProtocol="TCP", HealthCheckPath="/h"),
        # Health check matchers are not supported for TCP health checks
        _tcp(Matcher={"HttpCode": "200"}),
        # Health check enabled must be true for target groups with target type 'instance'
        _http(TargetType="instance", HealthCheckEnabled=False),
        # Target type 'alb' is not supported for target groups with HTTP protocol
        _http(TargetType="alb"),
        # Up to '1' Application Load Balancer target(s) can be registered, but '2' were specified
        _tcp(TargetType="alb", Targets=[{"Id": "a"}, {"Id": "b"}]),
        # Up to '1' Lambda function target(s) can be registered, but '2' were specified
        {"TargetType": "lambda", "Targets": [{"Id": LAMBDA_ARN + "a"}, {"Id": LAMBDA_ARN + "b"}]},
        # Target type 'lambda' is not supported with an IPv6 target group
        {"TargetType": "lambda", "IpAddressType": "ipv6"},
        # Protocol 'TCP_QUIC' is not supported with an IPv6 target group
        {"Protocol": "TCP_QUIC", "IpAddressType": "ipv6", "HealthCheckProtocol": "TCP"},
        # Target control port is not supported
        _tcp(HealthCheckProtocol="TCP", TargetControlPort=8080),
        # Instance ID '10.0.1.5' is not valid
        _http(TargetType="instance", Targets=[{"Id": "10.0.1.5"}]),
        # The IP address 'i-0123456789abcdef0' is not a valid IPv4 address
        _http(TargetType="ip", Targets=[{"Id": "i-0123456789abcdef0"}]),
        {"TargetType": "lambda", "Targets": [{"Id": "10.0.1.5"}]},
    ],
)
def test_rejects(validator, tg):
    assert list(validator.iter_errors(tg)) != []
