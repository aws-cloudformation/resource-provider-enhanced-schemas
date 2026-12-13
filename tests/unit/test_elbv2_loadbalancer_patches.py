"""Manual patch constraints on AWS::ElasticLoadBalancingV2::LoadBalancer."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_STRS = {"type": "array", "items": _STR}

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "EnablePrefixForIpv6SourceNat": _STR,
        "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": _STR,
        "IpAddressType": _STR,
        "LoadBalancerAttributes": {
            "type": "array",
            "items": {"$ref": "#/definitions/LoadBalancerAttribute"},
        },
        "Name": _STR,
        "Scheme": _STR,
        "SecurityGroups": _STRS,
        "SubnetMappings": {"type": "array", "items": {"type": "object"}},
        "Subnets": _STRS,
        "Type": _STR,
    },
    "definitions": {
        "LoadBalancerAttribute": {
            "type": "object",
            "properties": {"Key": _STR, "Value": _STR},
        },
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_elasticloadbalancingv2_loadbalancer")
    )
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "lb",
    [
        pytest.param({"Subnets": ["subnet-1", "subnet-2"]}, id="plain"),
        pytest.param({"Subnets": ["subnet-1", "subnet-2"], "Name": "my-lb-1"}, id="name ok"),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Name": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
            id="name 32",
        ),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Name": "internalx"}, id="name internalx"
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "x0.enabled", "Value": "true"},
                    {"Key": "x1.enabled", "Value": "true"},
                    {"Key": "x2.enabled", "Value": "true"},
                    {"Key": "x3.enabled", "Value": "true"},
                    {"Key": "x4.enabled", "Value": "true"},
                    {"Key": "x5.enabled", "Value": "true"},
                    {"Key": "x6.enabled", "Value": "true"},
                    {"Key": "x7.enabled", "Value": "true"},
                    {"Key": "x8.enabled", "Value": "true"},
                    {"Key": "x9.enabled", "Value": "true"},
                    {"Key": "x10.enabled", "Value": "true"},
                    {"Key": "x11.enabled", "Value": "true"},
                    {"Key": "x12.enabled", "Value": "true"},
                    {"Key": "x13.enabled", "Value": "true"},
                    {"Key": "x14.enabled", "Value": "true"},
                    {"Key": "x15.enabled", "Value": "true"},
                    {"Key": "x16.enabled", "Value": "true"},
                    {"Key": "x17.enabled", "Value": "true"},
                    {"Key": "x18.enabled", "Value": "true"},
                    {"Key": "x19.enabled", "Value": "true"},
                ],
            },
            id="20 attrs",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "deletion_protection.enabled", "Value": "True"}],
            },
            id="bool True",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "ipv6.deny_all_igw_traffic", "Value": "false"}],
            },
            id="igw ok",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "idle_timeout.timeout_seconds", "Value": "1"}],
            },
            id="idle 1",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "idle_timeout.timeout_seconds", "Value": "4000"}
                ],
            },
            id="idle 4000",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "idle_timeout.timeout_seconds", "Value": "+60"}],
            },
            id="idle +60",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "client_keep_alive.seconds", "Value": "60"}],
            },
            id="ka 60",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "client_keep_alive.seconds", "Value": "3600"}],
            },
            id="ka 3600",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "client_keep_alive.seconds", "Value": "604800"}],
            },
            id="ka 604800",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "secondary_ips.auto_assigned.per_subnet", "Value": "7"}
                ],
            },
            id="sip 7",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "routing.http.desync_mitigation_mode", "Value": "Defensive"}
                ],
            },
            id="desync Defensive",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "LoadBalancerAttributes": [
                    {
                        "Key": "dns_record.client_routing_policy",
                        "Value": "availability_zone_affinity",
                    }
                ],
            },
            id="dns ok",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "routing.http.xff_header_processing.mode", "Value": "preserve"}
                ],
            },
            id="xff ok",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "access_logs.s3.enabled", "Value": "true"},
                    {"Key": "access_logs.s3.bucket", "Value": "b"},
                ],
            },
            id="access bucket",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "access_logs.s3.enabled", "Value": "false"}],
            },
            id="access off",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "connection_logs.s3.enabled", "Value": "true"},
                    {"Key": "connection_logs.s3.bucket", "Value": "b"},
                ],
            },
            id="conn bucket",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "load_balancing.cross_zone.enabled", "Value": "true"}
                ],
            },
            id="alb xz true",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "LoadBalancerAttributes": [
                    {"Key": "load_balancing.cross_zone.enabled", "Value": "false"}
                ],
            },
            id="nlb xz false",
        ),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "IpAddressType": "dualstack-without-public-ipv4"},
            id="alb dswp",
        ),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Type": "network", "IpAddressType": "dualstack"},
            id="nlb dualstack",
        ),
        pytest.param(
            {
                "Type": "network",
                "SubnetMappings": [{"SubnetId": "s1", "AllocationId": "eipalloc-1"}],
            },
            id="nlb eip",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": "on",
                "SecurityGroups": ["sg-1"],
            },
            id="nlb enforce on sg",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": "off",
            },
            id="nlb enforce off no sg",
        ),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Type": "gateway", "SecurityGroups": []},
            id="gw sg empty",
        ),
        pytest.param({"Subnets": ["subnet-1", "subnet-2"], "Type": "gateway"}, id="gw plain"),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Type": "network", "Scheme": "internal"},
            id="nlb scheme",
        ),
        pytest.param(
            {
                "Type": "network",
                "Scheme": "internal",
                "SubnetMappings": [{"SubnetId": "s1", "PrivateIPv4Address": "10.0.1.5"}],
            },
            id="nlb private internal",
        ),
        pytest.param(
            {
                "Type": "network",
                "IpAddressType": "dualstack",
                "EnablePrefixForIpv6SourceNat": "on",
                "SubnetMappings": [{"SubnetId": "s1", "SourceNatIpv6Prefix": "auto_assigned"}],
            },
            id="nat prefix enable",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "IpAddressType": "dualstack",
                "EnablePrefixForIpv6SourceNat": "on",
            },
            id="nlb nat on dualstack",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "EnablePrefixForIpv6SourceNat": "off",
            },
            id="nlb nat off ipv4",
        ),
    ],
)
def test_accepts(validator, lb):
    assert list(validator.iter_errors(lb)) == []


@pytest.mark.parametrize(
    "lb",
    [
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Name": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
            id="name 33",
        ),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Name": "internal-lb"}, id="name internal-"
        ),
        pytest.param({"Subnets": ["subnet-1", "subnet-2"], "Name": "lb-"}, id="name trailing -"),
        pytest.param({"Subnets": ["subnet-1", "subnet-2"], "Name": "-lb"}, id="name leading -"),
        pytest.param({"Subnets": ["subnet-1", "subnet-2"], "Name": "my_lb"}, id="name _"),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "deletion_protection.enabled", "Value": "true"},
                    {"Key": "deletion_protection.enabled", "Value": "true"},
                ],
            },
            id="dup",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "deletion_protection.enabled", "Value": "true"},
                    {"Key": "x0.enabled", "Value": "true"},
                    {"Key": "x1.enabled", "Value": "true"},
                    {"Key": "x2.enabled", "Value": "true"},
                    {"Key": "x3.enabled", "Value": "true"},
                    {"Key": "x4.enabled", "Value": "true"},
                    {"Key": "x5.enabled", "Value": "true"},
                    {"Key": "x6.enabled", "Value": "true"},
                    {"Key": "x7.enabled", "Value": "true"},
                    {"Key": "x8.enabled", "Value": "true"},
                    {"Key": "x9.enabled", "Value": "true"},
                    {"Key": "x10.enabled", "Value": "true"},
                    {"Key": "x11.enabled", "Value": "true"},
                    {"Key": "x12.enabled", "Value": "true"},
                    {"Key": "x13.enabled", "Value": "true"},
                    {"Key": "x14.enabled", "Value": "true"},
                    {"Key": "x15.enabled", "Value": "true"},
                    {"Key": "x16.enabled", "Value": "true"},
                    {"Key": "x17.enabled", "Value": "true"},
                    {"Key": "x18.enabled", "Value": "true"},
                    {"Key": "x19.enabled", "Value": "true"},
                ],
            },
            id="21 attrs",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "deletion_protection.enabled", "Value": "yes"}],
            },
            id="bool yes",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "ipv6.deny_all_igw_traffic", "Value": "1"}],
            },
            id="igw bad",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "idle_timeout.timeout_seconds", "Value": "0"}],
            },
            id="idle 0",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "idle_timeout.timeout_seconds", "Value": "4001"}
                ],
            },
            id="idle 4001",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "client_keep_alive.seconds", "Value": "59"}],
            },
            id="ka 59",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "client_keep_alive.seconds", "Value": "604801"}],
            },
            id="ka 604801",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "secondary_ips.auto_assigned.per_subnet", "Value": "8"}
                ],
            },
            id="sip 8",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "routing.http.desync_mitigation_mode", "Value": "strict"}
                ],
            },
            id="desync strict",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "LoadBalancerAttributes": [
                    {"Key": "dns_record.client_routing_policy", "Value": "zone_affinity"}
                ],
            },
            id="dns bad",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "routing.http.xff_header_processing.mode", "Value": "drop"}
                ],
            },
            id="xff bad",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "access_logs.s3.enabled", "Value": "true"}],
            },
            id="access no bucket",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [{"Key": "connection_logs.s3.enabled", "Value": "true"}],
            },
            id="conn no bucket",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "application",
                "LoadBalancerAttributes": [
                    {"Key": "load_balancing.cross_zone.enabled", "Value": "false"}
                ],
            },
            id="alb xz false",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "LoadBalancerAttributes": [
                    {"Key": "load_balancing.cross_zone.enabled", "Value": "false"}
                ],
            },
            id="default xz false",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "IpAddressType": "dualstack-without-public-ipv4",
            },
            id="nlb dswp",
        ),
        pytest.param(
            {
                "Type": "application",
                "SubnetMappings": [
                    {"SubnetId": "s1", "AllocationId": "eipalloc-1"},
                    {"SubnetId": "s2"},
                ],
            },
            id="alb eip",
        ),
        pytest.param(
            {
                "SubnetMappings": [
                    {"SubnetId": "s1", "AllocationId": "eipalloc-1"},
                    {"SubnetId": "s2"},
                ]
            },
            id="default eip",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": "off",
                "SecurityGroups": ["sg-1"],
            },
            id="alb enforce off",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": "on",
            },
            id="nlb enforce on no sg",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": "on",
                "SecurityGroups": [],
            },
            id="nlb enforce on empty sg",
        ),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Type": "gateway", "Scheme": "internal"},
            id="gw scheme",
        ),
        pytest.param(
            {"Subnets": ["subnet-1", "subnet-2"], "Type": "gateway", "SecurityGroups": ["sg-1"]},
            id="gw sg",
        ),
        pytest.param(
            {
                "Type": "network",
                "Scheme": "internet-facing",
                "SubnetMappings": [{"SubnetId": "s1", "PrivateIPv4Address": "10.0.1.5"}],
            },
            id="nlb private if",
        ),
        pytest.param(
            {
                "Type": "network",
                "IpAddressType": "dualstack",
                "SubnetMappings": [{"SubnetId": "s1", "SourceNatIpv6Prefix": "auto_assigned"}],
            },
            id="nat prefix no enable",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "IpAddressType": "dualstack",
                "EnablePrefixForIpv6SourceNat": "on",
                "SecurityGroups": ["sg-1"],
            },
            id="alb nat on",
        ),
        pytest.param(
            {
                "Subnets": ["subnet-1", "subnet-2"],
                "Type": "network",
                "EnablePrefixForIpv6SourceNat": "on",
            },
            id="nlb nat on ipv4",
        ),
    ],
)
def test_rejects(validator, lb):
    assert list(validator.iter_errors(lb)) != []


def test_attribute_keys_are_unique_by_key():
    ops = _load_manual("aws_elasticloadbalancingv2_loadbalancer")
    assert {
        "op": "add",
        "path": "/properties/LoadBalancerAttributes/uniqueKeys",
        "value": ["Key"],
    } in ops
