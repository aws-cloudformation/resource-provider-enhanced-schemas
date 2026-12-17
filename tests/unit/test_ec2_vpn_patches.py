"""Manual patch constraints on AWS::EC2::VPNConnection and the Client VPN resources."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

# The properties the patches touch, typed as in the registry schemas.
VPN_BASE = {
    "type": "object",
    "properties": {
        "TransitGatewayId": {"type": "string"},
        "VpnGatewayId": {"type": "string"},
        "VpnTunnelOptionsSpecifications": {
            "type": "array",
            "items": {"$ref": "#/definitions/VpnTunnelOptionsSpecification"},
        },
    },
    "definitions": {
        "VpnTunnelOptionsSpecification": {
            "type": "object",
            "properties": {
                "PreSharedKey": {"type": "string"},
                "TunnelInsideCidr": {"type": "string"},
            },
        },
    },
}

ENDPOINT_BASE = {
    "type": "object",
    "properties": {
        "AuthenticationOptions": {
            "type": "array",
            "items": {"$ref": "#/definitions/ClientAuthenticationRequest"},
        },
        "ClientCidrBlock": {"type": "string"},
        "ConnectionLogOptions": {"$ref": "#/definitions/ConnectionLogOptions"},
        "SessionTimeoutHours": {"type": "integer"},
        "VpnPort": {"type": "integer"},
    },
    "definitions": {
        "ClientAuthenticationRequest": {
            "type": "object",
            "properties": {
                "ActiveDirectory": {"type": "object"},
                "FederatedAuthentication": {"type": "object"},
                "MutualAuthentication": {"type": "object"},
                "Type": {"type": "string"},
            },
            "required": ["Type"],
        },
        "ConnectionLogOptions": {
            "type": "object",
            "properties": {
                "CloudwatchLogGroup": {"type": "string"},
                "Enabled": {"type": "boolean"},
            },
            "required": ["Enabled"],
        },
    },
}

RULE_BASE = {
    "type": "object",
    "properties": {
        "AccessGroupId": {"type": "string"},
        "AuthorizeAllGroups": {"type": "boolean"},
    },
}

CERT = {
    "Type": "certificate-authentication",
    "MutualAuthentication": {"ClientRootCertificateChainArn": "arn"},
}


def _validator(base, name):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(name))
    return Validator(translate_custom_keywords(patched))


@pytest.fixture(scope="module")
def vpn():
    return _validator(VPN_BASE, "aws_ec2_vpnconnection")


@pytest.fixture(scope="module")
def endpoint():
    return _validator(ENDPOINT_BASE, "aws_ec2_clientvpnendpoint")


@pytest.fixture(scope="module")
def rule():
    return _validator(RULE_BASE, "aws_ec2_clientvpnauthorizationrule")


def _tunnel(**props):
    return {"VpnGatewayId": "vgw-1", "VpnTunnelOptionsSpecifications": [props]}


@pytest.mark.parametrize(
    "props",
    [
        {"VpnGatewayId": "vgw-1"},
        {"TransitGatewayId": "tgw-1"},
        _tunnel(PreSharedKey="abcdefgh"),
        _tunnel(PreSharedKey="a" * 64),
        _tunnel(PreSharedKey="_a.b_c.d9"),
        _tunnel(PreSharedKey=""),
        _tunnel(TunnelInsideCidr="169.254.100.0/30"),
        _tunnel(TunnelInsideCidr=""),
    ],
)
def test_vpn_accepts(vpn, props):
    assert list(vpn.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # The request must not contain both parameter vpnGatewayId and transitGatewayId
        {"VpnGatewayId": "vgw-1", "TransitGatewayId": "tgw-1"},
        # Value for parameter PreSharedKey is invalid.
        _tunnel(PreSharedKey="abcdefg"),
        _tunnel(PreSharedKey="a" * 65),
        _tunnel(PreSharedKey="0abcdefg"),
        _tunnel(PreSharedKey="abcd-efgh"),
        # Value (169.254.169.252/30) for parameter TunnelInsideCidr is invalid.
        _tunnel(TunnelInsideCidr="169.254.169.252/30"),
        _tunnel(TunnelInsideCidr="169.254.1.0/30"),
        # Value (10.0.0.0/30) for parameter TunnelInsideCidr is invalid.
        _tunnel(TunnelInsideCidr="10.0.0.0/30"),
        _tunnel(TunnelInsideCidr="169.254.100.0/29"),
    ],
)
def test_vpn_rejects(vpn, props):
    assert list(vpn.iter_errors(props)) != []


@pytest.mark.parametrize(
    "props",
    [
        {"AuthenticationOptions": [CERT]},
        {"VpnPort": 443},
        {"VpnPort": 1194},
        {"SessionTimeoutHours": 24},
        {"ClientCidrBlock": "10.100.0.0/22"},
        {"ClientCidrBlock": "10.0.0.0/12"},
        {"ConnectionLogOptions": {"Enabled": False}},
        {"ConnectionLogOptions": {"Enabled": True, "CloudwatchLogGroup": "group"}},
        {
            "AuthenticationOptions": [
                {
                    "Type": "directory-service-authentication",
                    "ActiveDirectory": {"DirectoryId": "d-1"},
                },
                CERT,
            ]
        },
    ],
)
def test_endpoint_accepts(endpoint, props):
    assert list(endpoint.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Vpn port you provided is not valid; valid values are [443, 1194]
        {"VpnPort": 8443},
        # Session Timeout you provided is not valid; valid values are [8, 10, 12, 24]
        {"SessionTimeoutHours": 9},
        # Client cidr block must be of size /12 or smaller
        {"ClientCidrBlock": "10.0.0.0/8"},
        {"ClientCidrBlock": "10.0.0.0/11"},
        {"ClientCidrBlock": "10.0.0.0/23"},
        # Please provide a cloudwatch log group
        {"ConnectionLogOptions": {"Enabled": True}},
        # Mutual authentication is required but is missing in the request
        {"AuthenticationOptions": [{"Type": "certificate-authentication"}]},
        # Certificate authentication is specified as type but unmatching authentication information is provided
        {"AuthenticationOptions": [{**CERT, "ActiveDirectory": {"DirectoryId": "d-1"}}]},
    ],
)
def test_endpoint_rejects(endpoint, props):
    assert list(endpoint.iter_errors(props)) != []


@pytest.mark.parametrize(
    "props",
    [
        {"AuthorizeAllGroups": True},
        {"AccessGroupId": "group"},
        {"AuthorizeAllGroups": False, "AccessGroupId": "group"},
        {"AuthorizeAllGroups": True, "AccessGroupId": ""},
    ],
)
def test_rule_accepts(rule, props):
    assert list(rule.iter_errors(props)) == []


def test_rule_rejects_all_groups_with_a_group(rule):
    # You can specify either access-group-id or authorize-all-groups, not both
    assert list(rule.iter_errors({"AuthorizeAllGroups": True, "AccessGroupId": "group"})) != []
