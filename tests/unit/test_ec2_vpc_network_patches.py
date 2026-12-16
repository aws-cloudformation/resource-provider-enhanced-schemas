"""Manual patch constraints on the AWS::EC2 VPC networking resources."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

STRING = {"type": "string"}
STRINGS = {"type": "array", "items": STRING}

# The properties the patches touch, typed as in the registry schemas.
BASES = {
    "aws_ec2_vpc": {
        "CidrBlock": STRING,
        "Ipv4IpamPoolId": STRING,
        "Ipv4NetmaskLength": {"type": "integer"},
    },
    "aws_ec2_subnet": {
        "CidrBlock": STRING,
        "EnableDns64": {"type": "boolean"},
        "Ipv4IpamPoolId": STRING,
        "Ipv4NetmaskLength": {"type": "integer"},
        "Ipv6CidrBlock": STRING,
        "Ipv6CidrBlocks": STRINGS,
        "Ipv6IpamPoolId": STRING,
        "Ipv6NetmaskLength": {"type": "integer"},
        "Ipv6Native": {"type": "boolean"},
    },
    "aws_ec2_secondarynetwork": {"Ipv4CidrBlock": STRING},
    "aws_ec2_route": {
        name: STRING
        for name in (
            "CarrierGatewayId",
            "CoreNetworkArn",
            "EgressOnlyInternetGatewayId",
            "GatewayId",
            "InstanceId",
            "LocalGatewayId",
            "NatGatewayId",
            "NetworkInterfaceId",
            "OdbNetworkArn",
            "TransitGatewayId",
            "VpcEndpointId",
            "VpcPeeringConnectionId",
        )
    },
    "aws_ec2_vpcendpoint": {
        "RouteTableIds": STRINGS,
        "ServiceName": STRING,
        "SubnetIds": STRINGS,
        "VpcEndpointType": STRING,
    },
    "aws_ec2_prefixlist": {
        "AddressFamily": STRING,
        "Entries": {"type": "array", "items": {"type": "object", "properties": {"Cidr": STRING}}},
        "PrefixListName": STRING,
    },
    "aws_ec2_dhcpoptions": {
        "DomainName": STRING,
        "DomainNameServers": STRINGS,
        "Ipv6AddressPreferredLeaseTime": {"type": "integer"},
        "NetbiosNameServers": STRINGS,
        "NetbiosNodeType": {"type": "integer"},
        "NtpServers": STRINGS,
        "Tags": {"type": "array"},
    },
}

_cache: dict[str, Validator] = {}


def _validate(resource, props):
    if resource not in _cache:
        base = {"type": "object", "properties": BASES[resource]}
        patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource))
        _cache[resource] = Validator(translate_custom_keywords(patched))
    return list(_cache[resource].iter_errors(props))


V6 = "2600:1f18::/64"
GATEWAY_S3 = {"VpcEndpointType": "Gateway", "ServiceName": "com.amazonaws.us-east-1.s3"}
NTP = ["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"]


@pytest.mark.parametrize(
    ("resource", "props"),
    [
        ("aws_ec2_vpc", {"CidrBlock": "10.0.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "10.0.0.0/28"}),
        ("aws_ec2_vpc", {"CidrBlock": "100.64.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "240.0.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "223.255.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "169.255.0.0/16"}),
        ("aws_ec2_vpc", {"Ipv4IpamPoolId": "ipam-pool-1", "Ipv4NetmaskLength": 16}),
        ("aws_ec2_subnet", {"CidrBlock": "10.0.0.0/16"}),
        ("aws_ec2_subnet", {"CidrBlock": "10.0.0.0/28"}),
        ("aws_ec2_subnet", {"Ipv6Native": True, "Ipv6CidrBlock": V6}),
        ("aws_ec2_subnet", {"Ipv6Native": False, "CidrBlock": "10.0.0.0/24", "Ipv6CidrBlock": V6}),
        ("aws_ec2_subnet", {"EnableDns64": True, "CidrBlock": "10.0.0.0/24", "Ipv6CidrBlock": V6}),
        (
            "aws_ec2_subnet",
            {"EnableDns64": True, "CidrBlock": "10.0.0.0/24", "Ipv6CidrBlocks": [V6]},
        ),
        ("aws_ec2_subnet", {"EnableDns64": False, "CidrBlock": "10.0.0.0/24"}),
        ("aws_ec2_secondarynetwork", {"Ipv4CidrBlock": "10.0.0.0/12"}),
        ("aws_ec2_secondarynetwork", {"Ipv4CidrBlock": "10.64.0.0/28"}),
        ("aws_ec2_route", {"GatewayId": "igw-1"}),
        ("aws_ec2_route", {"OdbNetworkArn": "arn:aws:odb:us-east-1:123456789012:odb-network/x"}),
        ("aws_ec2_vpcendpoint", {**GATEWAY_S3, "RouteTableIds": ["rtb-1"]}),
        (
            "aws_ec2_vpcendpoint",
            {"VpcEndpointType": "Gateway", "ServiceName": "com.amazonaws.us-east-1.dynamodb"},
        ),
        (
            "aws_ec2_vpcendpoint",
            {
                "VpcEndpointType": "Gateway",
                "ServiceName": "com.amazonaws.vpce.us-east-1.vpce-svc-1",
            },
        ),
        ("aws_ec2_vpcendpoint", {**GATEWAY_S3, "SubnetIds": []}),
        (
            "aws_ec2_vpcendpoint",
            {"VpcEndpointType": "Interface", "ServiceName": "com.amazonaws.us-east-1.ec2"},
        ),
        (
            "aws_ec2_vpcendpoint",
            {"VpcEndpointType": "GatewayLoadBalancer", "RouteTableIds": ["rtb-1"]},
        ),
        ("aws_ec2_prefixlist", {"AddressFamily": "IPv4", "Entries": [{"Cidr": "10.0.0.0/16"}]}),
        ("aws_ec2_prefixlist", {"AddressFamily": "IPv6", "Entries": [{"Cidr": "2001:db8::/32"}]}),
        ("aws_ec2_prefixlist", {"PrefixListName": "com.example.list"}),
        ("aws_ec2_prefixlist", {"PrefixListName": "com.awsx"}),
        ("aws_ec2_dhcpoptions", {"DomainNameServers": ["AmazonProvidedDNS"]}),
        ("aws_ec2_dhcpoptions", {"DomainName": "example.com"}),
        ("aws_ec2_dhcpoptions", {"NtpServers": NTP}),
    ],
)
def test_accepts(resource, props):
    assert _validate(resource, props) == []


@pytest.mark.parametrize(
    ("resource", "props"),
    [
        # The CIDR '10.98.0.0/15' is invalid.
        ("aws_ec2_vpc", {"CidrBlock": "10.98.0.0/15"}),
        ("aws_ec2_vpc", {"CidrBlock": "10.99.0.0/29"}),
        # The CIDR '224.0.0.0/16' is invalid. (also 127, 169.254 and 0)
        ("aws_ec2_vpc", {"CidrBlock": "224.0.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "239.1.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "127.0.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "169.254.0.0/16"}),
        ("aws_ec2_vpc", {"CidrBlock": "0.0.0.0/16"}),
        # The CIDR '10.0.0.0/29' is invalid.
        ("aws_ec2_subnet", {"CidrBlock": "10.0.0.0/29"}),
        ("aws_ec2_subnet", {"CidrBlock": "10.0.0.0/15"}),
        # When specifying ipv4 parameters, cidrBlock or ipv4IpamPoolId, you cannot set ipv6Native to true.
        ("aws_ec2_subnet", {"Ipv6Native": True, "CidrBlock": "10.0.0.0/24", "Ipv6CidrBlock": V6}),
        # Cannot set enable-dns64 to true unless the subnet ... has an IPv6 CIDR block associated with it.
        ("aws_ec2_subnet", {"EnableDns64": True, "CidrBlock": "10.0.0.0/24"}),
        # Secondary network CIDR blocks must be between /12 and /28.
        ("aws_ec2_secondarynetwork", {"Ipv4CidrBlock": "10.0.0.0/11"}),
        ("aws_ec2_secondarynetwork", {"Ipv4CidrBlock": "10.64.0.0/29"}),
        # The request must contain exactly one of gatewayId, localGatewayId, ...
        ("aws_ec2_route", {}),
        ("aws_ec2_route", {"GatewayId": "igw-1", "NatGatewayId": "nat-1"}),
        # Endpoint type (Gateway) does not match available service types ([Interface]).
        (
            "aws_ec2_vpcendpoint",
            {"VpcEndpointType": "Gateway", "ServiceName": "com.amazonaws.ap-northeast-1.ec2"},
        ),
        # Subnet IDs are only supported for Interface and GatewayLoadBalancer type VPC Endpoints.
        ("aws_ec2_vpcendpoint", {**GATEWAY_S3, "SubnetIds": ["subnet-1"]}),
        # Route table IDs are only supported for Gateway type VPC Endpoint.
        ("aws_ec2_vpcendpoint", {"VpcEndpointType": "Interface", "RouteTableIds": ["rtb-1"]}),
        # An (IPv4) prefix list cannot contain an (2001:db8::/32) CIDR.
        ("aws_ec2_prefixlist", {"AddressFamily": "IPv4", "Entries": [{"Cidr": "2001:db8::/32"}]}),
        # The prefix list name cannot begin with (com.amazonaws., com.amazon., com.aws.).
        ("aws_ec2_prefixlist", {"PrefixListName": "com.amazonaws.cdkpf"}),
        ("aws_ec2_prefixlist", {"PrefixListName": "com.amazon.list"}),
        ("aws_ec2_prefixlist", {"PrefixListName": "com.aws.list"}),
        # The request must contain the parameter dhcpConfigurations
        ("aws_ec2_dhcpoptions", {}),
        ("aws_ec2_dhcpoptions", {"Tags": [{"Key": "k", "Value": "v"}]}),
        # Value (...) for parameter value is invalid. Invalid DHCP option value.
        ("aws_ec2_dhcpoptions", {"NtpServers": [*NTP, "1.1.1.5"]}),
    ],
)
def test_rejects(resource, props):
    assert _validate(resource, props) != []
