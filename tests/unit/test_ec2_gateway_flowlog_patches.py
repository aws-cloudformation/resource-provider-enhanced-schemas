"""Manual patch constraints on AWS::EC2 gateways, flow logs and related resources."""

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
    "aws_ec2_natgateway": {
        "AllocationId": STRING,
        "AvailabilityMode": STRING,
        "AvailabilityZoneAddresses": {"type": "array"},
        "ConnectivityType": STRING,
        "SecondaryPrivateIpAddressCount": {"type": "integer"},
        "SecondaryPrivateIpAddresses": STRINGS,
    },
    "aws_ec2_transitgateway": {
        "AmazonSideAsn": {"type": "integer"},
        "TransitGatewayCidrBlocks": STRINGS,
    },
    "aws_ec2_transitgatewayroute": {
        "Blackhole": {"type": "boolean"},
        "TransitGatewayAttachmentId": STRING,
    },
    "aws_ec2_flowlog": {
        "DeliverLogsPermissionArn": STRING,
        "LogDestination": STRING,
        "LogDestinationType": STRING,
        "LogGroupName": STRING,
        "MaxAggregationInterval": {"type": "integer"},
        "ResourceType": STRING,
        "TrafficType": STRING,
    },
    "aws_ec2_eipassociation": {"AllocationId": STRING, "EIP": STRING},
    "aws_ec2_placementgroup": {
        "PartitionCount": {"type": "integer"},
        "SpreadLevel": STRING,
        "Strategy": STRING,
    },
    "aws_ec2_trafficmirrortarget": {
        "GatewayLoadBalancerEndpointId": STRING,
        "NetworkInterfaceId": STRING,
        "NetworkLoadBalancerArn": STRING,
    },
    "aws_ec2_instanceeventwindow": {"CronExpression": STRING, "TimeRanges": {"type": "array"}},
}

_cache: dict[str, Validator] = {}


def _validate(resource, props):
    if resource not in _cache:
        base = {"type": "object", "properties": BASES[resource]}
        patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource))
        _cache[resource] = Validator(translate_custom_keywords(patched))
    return list(_cache[resource].iter_errors(props))


ROLE = "arn:aws:iam::123456789012:role/flow-logs"
S3 = {"LogDestinationType": "s3", "LogDestination": "arn:aws:s3:::bucket"}
RANGE = {"StartWeekDay": "monday", "StartHour": 2, "EndWeekDay": "monday", "EndHour": 6}
CRON = "* 21-23 * * 2,3"


@pytest.mark.parametrize(
    ("resource", "props"),
    [
        ("aws_ec2_natgateway", {"AllocationId": "eipalloc-1"}),
        ("aws_ec2_natgateway", {"ConnectivityType": "public", "AllocationId": "eipalloc-1"}),
        ("aws_ec2_natgateway", {"ConnectivityType": "private"}),
        ("aws_ec2_natgateway", {"ConnectivityType": "private", "AllocationId": ""}),
        ("aws_ec2_natgateway", {"AvailabilityMode": "regional"}),
        ("aws_ec2_natgateway", {"AvailabilityZoneAddresses": [{"AvailabilityZone": "us-east-1a"}]}),
        (
            "aws_ec2_natgateway",
            {"ConnectivityType": "private", "SecondaryPrivateIpAddressCount": 1},
        ),
        (
            "aws_ec2_natgateway",
            {
                "ConnectivityType": "private",
                "SecondaryPrivateIpAddressCount": 1,
                "SecondaryPrivateIpAddresses": [],
            },
        ),
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 64512}),
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 65534}),
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 4200000000}),
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 4294967294}),
        ("aws_ec2_transitgateway", {"TransitGatewayCidrBlocks": ["10.0.0.0/24", "10.1.0.0/16"]}),
        ("aws_ec2_transitgateway", {"TransitGatewayCidrBlocks": ["2001:db8::/64"]}),
        ("aws_ec2_transitgatewayroute", {"Blackhole": True}),
        (
            "aws_ec2_transitgatewayroute",
            {"Blackhole": False, "TransitGatewayAttachmentId": "tgw-attach-1"},
        ),
        ("aws_ec2_transitgatewayroute", {"Blackhole": True, "TransitGatewayAttachmentId": ""}),
        ("aws_ec2_flowlog", {"LogGroupName": "group", "DeliverLogsPermissionArn": ROLE}),
        (
            "aws_ec2_flowlog",
            {"LogDestinationType": "cloud-watch-logs", "DeliverLogsPermissionArn": ROLE},
        ),
        ("aws_ec2_flowlog", S3),
        (
            "aws_ec2_flowlog",
            {"LogDestinationType": "kinesis-data-firehose", "LogDestination": "arn"},
        ),
        ("aws_ec2_flowlog", {**S3, "MaxAggregationInterval": 60}),
        ("aws_ec2_flowlog", {**S3, "MaxAggregationInterval": 600}),
        ("aws_ec2_flowlog", {**S3, "ResourceType": "TransitGateway"}),
        ("aws_ec2_flowlog", {**S3, "ResourceType": "VPC", "TrafficType": "ALL"}),
        ("aws_ec2_eipassociation", {"AllocationId": "eipalloc-1"}),
        ("aws_ec2_eipassociation", {"EIP": "192.0.2.1"}),
        (
            "aws_ec2_placementgroup",
            {"Strategy": "partition", "PartitionCount": 3, "SpreadLevel": "rack"},
        ),
        ("aws_ec2_placementgroup", {"Strategy": "spread", "SpreadLevel": "host"}),
        ("aws_ec2_placementgroup", {"Strategy": "cluster"}),
        ("aws_ec2_trafficmirrortarget", {"NetworkInterfaceId": "eni-1"}),
        ("aws_ec2_instanceeventwindow", {"CronExpression": CRON}),
        ("aws_ec2_instanceeventwindow", {"TimeRanges": [RANGE]}),
        ("aws_ec2_instanceeventwindow", {"CronExpression": CRON, "TimeRanges": []}),
    ],
)
def test_accepts(resource, props):
    assert _validate(resource, props) == []


@pytest.mark.parametrize(
    ("resource", "props"),
    [
        # AllocationId cannot be specified for a NAT Gateway with Connectivity Type private.
        ("aws_ec2_natgateway", {"ConnectivityType": "private", "AllocationId": "eipalloc-1"}),
        # The request must include the AllocationId parameter.
        ("aws_ec2_natgateway", {}),
        ("aws_ec2_natgateway", {"ConnectivityType": "public"}),
        # The request cannot contain both secondary private Ip addresses and secondary private Ip addresses count ...
        (
            "aws_ec2_natgateway",
            {
                "ConnectivityType": "private",
                "SecondaryPrivateIpAddressCount": 1,
                "SecondaryPrivateIpAddresses": ["10.0.0.10"],
            },
        ),
        # Value (<n>) for parameter amazonSideAsn is invalid.
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 64511}),
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 65535}),
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 4199999999}),
        ("aws_ec2_transitgateway", {"AmazonSideAsn": 4294967295}),
        # IPv4 Transit Gateway CIDR blocks must have a mask length of 24 or shorter.
        ("aws_ec2_transitgateway", {"TransitGatewayCidrBlocks": ["10.0.0.0/25"]}),
        # The request must contain exactly one of Blackhole, or TransitGatewayAttachmentId
        (
            "aws_ec2_transitgatewayroute",
            {"Blackhole": True, "TransitGatewayAttachmentId": "tgw-attach-1"},
        ),
        # DeliverLogsPermissionArn can't be empty if LogDestinationType is cloud-watch-logs.
        ("aws_ec2_flowlog", {"LogGroupName": "group"}),
        ("aws_ec2_flowlog", {"LogDestinationType": "cloud-watch-logs", "LogDestination": "arn"}),
        # LogDestination can't be empty if LogGroupName is not provided.
        ("aws_ec2_flowlog", {"LogDestinationType": "s3"}),
        # Invalid Flow Log Max Aggregation Interval.
        ("aws_ec2_flowlog", {**S3, "MaxAggregationInterval": 300}),
        # traffic-type is not supported when the resource-type is TransitGateway or TransitGatewayAttachment
        ("aws_ec2_flowlog", {**S3, "ResourceType": "TransitGateway", "TrafficType": "ALL"}),
        (
            "aws_ec2_flowlog",
            {**S3, "ResourceType": "TransitGatewayAttachment", "TrafficType": "ALL"},
        ),
        # You may specify public IP or allocation id, but not both in the same call
        ("aws_ec2_eipassociation", {"AllocationId": "eipalloc-1", "EIP": "192.0.2.1"}),
        # partition-count is only available with the 'partition' strategy.
        ("aws_ec2_placementgroup", {"Strategy": "cluster", "PartitionCount": 3}),
        ("aws_ec2_placementgroup", {"Strategy": "spread", "PartitionCount": 3}),
        # spread-level is only available with the 'spread' or 'partition' strategy.
        ("aws_ec2_placementgroup", {"Strategy": "cluster", "SpreadLevel": "host"}),
        # Request should contain exactly one of NetworkInterfaceId or NetworkLoadBalancerArn or ...
        ("aws_ec2_trafficmirrortarget", {}),
        (
            "aws_ec2_trafficmirrortarget",
            {"NetworkInterfaceId": "eni-1", "NetworkLoadBalancerArn": "arn"},
        ),
        # Exactly one of TimeRanges or CronExpression must be specified.
        ("aws_ec2_instanceeventwindow", {}),
        ("aws_ec2_instanceeventwindow", {"CronExpression": CRON, "TimeRanges": [RANGE]}),
    ],
)
def test_rejects(resource, props):
    assert _validate(resource, props) != []
