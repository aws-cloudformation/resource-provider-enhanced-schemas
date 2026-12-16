"""Manual patch constraints on AWS::EC2 instances, launch templates, key pairs and security groups."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

STRING = {"type": "string"}
RULE = {"type": "object", "properties": {"Description": STRING, "IpProtocol": STRING}}

# The properties the patches touch, typed as in the registry schemas.
BASES = {
    "aws_ec2_instance": {
        "properties": {
            "CpuOptions": {
                "type": "object",
                "properties": {
                    "CoreCount": {"type": "integer"},
                    "ThreadsPerCore": {"type": "integer"},
                },
            },
            "EnclaveOptions": {"type": "object", "properties": {"Enabled": {"type": "boolean"}}},
            "HibernationOptions": {
                "type": "object",
                "properties": {"Configured": {"type": "boolean"}},
            },
            "HostResourceGroupArn": STRING,
            "Ipv6AddressCount": {"type": "integer"},
            "Ipv6Addresses": {"type": "array"},
            "NetworkInterfaces": {
                "type": "array",
                "items": {"$ref": "#/definitions/NetworkInterface"},
            },
            "SubnetId": STRING,
            "Tenancy": STRING,
        },
        "definitions": {
            "BlockDeviceMapping": {"type": "object"},
            "NetworkInterface": {
                "type": "object",
                "properties": {
                    "AssociatePublicIpAddress": {"type": "boolean"},
                    "DeviceIndex": STRING,
                    "NetworkInterfaceId": STRING,
                },
            },
        },
    },
    "aws_ec2_launchtemplate": {
        "properties": {
            "LaunchTemplateData": {"$ref": "#/definitions/LaunchTemplateData"},
            "LaunchTemplateName": STRING,
        },
        "definitions": {
            "BlockDeviceMapping": {"type": "object"},
            "LaunchTemplateData": {
                "type": "object",
                "properties": {"InstanceRequirements": {"type": "object"}, "InstanceType": STRING},
            },
            "NetworkInterface": {"type": "object"},
        },
    },
    "aws_ec2_keypair": {"properties": {"KeyName": STRING}},
    "aws_ec2_securitygroup": {
        "properties": {
            "GroupDescription": STRING,
            "GroupName": STRING,
            "SecurityGroupIngress": {"type": "array", "items": {"$ref": "#/definitions/Ingress"}},
            "VpcId": STRING,
        },
        "definitions": {
            "Egress": {
                "type": "object",
                "properties": {"FromPort": {"type": "integer"}, "ToPort": {"type": "integer"}},
            },
            "Ingress": {
                "type": "object",
                "properties": {
                    "CidrIp": STRING,
                    "Description": STRING,
                    "FromPort": {"type": "integer"},
                    "IpProtocol": STRING,
                    "ToPort": {"type": "integer"},
                },
            },
        },
    },
    "aws_ec2_securitygroupingress": {
        "properties": {
            "CidrIp": STRING,
            "Description": STRING,
            "FromPort": {"type": "integer"},
            "IpProtocol": STRING,
            "ToPort": {"type": "integer"},
        },
    },
}

_cache: dict[str, Validator] = {}


def _validate(resource, props):
    if resource not in _cache:
        base = {"type": "object", **BASES[resource]}
        patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource))
        _cache[resource] = Validator(translate_custom_keywords(patched))
    return list(_cache[resource].iter_errors(props))


HRG = "arn:aws:resource-groups:us-east-1:123456789012:group/hosts"
REQUIREMENTS = {"VCpuCount": {"Min": 1}, "MemoryMiB": {"Min": 512}}


def _sg(**props):
    return {"GroupDescription": "d", **props}


def _ingress(**rule):
    return _sg(SecurityGroupIngress=[{"CidrIp": "10.0.0.0/16", **rule}])


@pytest.mark.parametrize(
    ("resource", "props"),
    [
        ("aws_ec2_instance", {"CpuOptions": {"CoreCount": 2, "ThreadsPerCore": 1}}),
        ("aws_ec2_instance", {"CpuOptions": {"CoreCount": 1, "ThreadsPerCore": 2}}),
        (
            "aws_ec2_instance",
            {"NetworkInterfaces": [{"AssociatePublicIpAddress": True, "DeviceIndex": "0"}]},
        ),
        (
            "aws_ec2_instance",
            {"NetworkInterfaces": [{"AssociatePublicIpAddress": False, "DeviceIndex": "1"}]},
        ),
        (
            "aws_ec2_instance",
            {"EnclaveOptions": {"Enabled": True}, "HibernationOptions": {"Configured": False}},
        ),
        ("aws_ec2_instance", {"HostResourceGroupArn": HRG, "Tenancy": "host"}),
        ("aws_ec2_instance", {"HostResourceGroupArn": HRG}),
        ("aws_ec2_instance", {"Tenancy": "default"}),
        ("aws_ec2_instance", {"Ipv6AddressCount": 1}),
        ("aws_ec2_instance", {"Ipv6AddressCount": 1, "Ipv6Addresses": []}),
        ("aws_ec2_launchtemplate", {"LaunchTemplateName": "my-lt_(1).v/2"}),
        ("aws_ec2_launchtemplate", {"LaunchTemplateName": "abc"}),
        ("aws_ec2_launchtemplate", {"LaunchTemplateName": "a" * 128}),
        ("aws_ec2_launchtemplate", {"LaunchTemplateData": {"InstanceRequirements": REQUIREMENTS}}),
        ("aws_ec2_launchtemplate", {"LaunchTemplateData": {"InstanceType": "t3.micro"}}),
        ("aws_ec2_keypair", {"KeyName": "my-key"}),
        ("aws_ec2_keypair", {"KeyName": "my key"}),
        ("aws_ec2_keypair", {"KeyName": "k"}),
        ("aws_ec2_securitygroup", _sg(GroupName="my-sg")),
        ("aws_ec2_securitygroup", _sg(GroupName="sgx-1")),
        ("aws_ec2_securitygroup", _sg(GroupName="n" * 255)),
        (
            "aws_ec2_securitygroup",
            _ingress(IpProtocol="tcp", Description="HTTPS from VPC [a]{b}!$*"),
        ),
        ("aws_ec2_securitygroup", _ingress(IpProtocol="-1", Description="a" * 255)),
        *(
            ("aws_ec2_securitygroup", _ingress(IpProtocol=protocol))
            for protocol in (
                "TCP",
                "Udp",
                "ICMP",
                "icmpv6",
                "all",
                "ALL",
                "-1",
                "0",
                "4",
                "6",
                "50",
                "255",
                "006",
            )
        ),
        (
            "aws_ec2_securitygroupingress",
            {"CidrIp": "10.0.0.0/16", "IpProtocol": "50", "Description": "ok"},
        ),
    ],
)
def test_accepts(resource, props):
    assert _validate(resource, props) == []


@pytest.mark.parametrize(
    ("resource", "props"),
    [
        # A value of 3 for ThreadsPerCore is not a valid value for the c5.xlarge instance type.
        ("aws_ec2_instance", {"CpuOptions": {"CoreCount": 2, "ThreadsPerCore": 3}}),
        ("aws_ec2_instance", {"CpuOptions": {"CoreCount": 2, "ThreadsPerCore": 0}}),
        # A value of 0 for CoreCount is not a valid value for the c5.xlarge instance type.
        ("aws_ec2_instance", {"CpuOptions": {"CoreCount": 0, "ThreadsPerCore": 1}}),
        # The associatePublicIPAddress parameter can only be specified for the network interface with DeviceIndex 0.
        (
            "aws_ec2_instance",
            {"NetworkInterfaces": [{"AssociatePublicIpAddress": True, "DeviceIndex": "1"}]},
        ),
        # You cannot enable Nitro Enclaves and hibernation on the same instance.
        (
            "aws_ec2_instance",
            {"EnclaveOptions": {"Enabled": True}, "HibernationOptions": {"Configured": True}},
        ),
        # Invalid value 'default' for tenancy. When HostResourceGroupArn is specified, tenancy must be set to 'host'
        ("aws_ec2_instance", {"HostResourceGroupArn": HRG, "Tenancy": "default"}),
        # Both Ipv6Addresses and Ipv6AddressCount cannot be specified
        (
            "aws_ec2_instance",
            {"Ipv6AddressCount": 1, "Ipv6Addresses": [{"Ipv6Address": "2600:1f18::1"}]},
        ),
        # A launch template name must be between 3 and 128 characters, and may contain letters, numbers, ...
        ("aws_ec2_launchtemplate", {"LaunchTemplateName": "\u30c6\u30b9\u30c8\u7528"}),
        ("aws_ec2_launchtemplate", {"LaunchTemplateName": "ab"}),
        ("aws_ec2_launchtemplate", {"LaunchTemplateName": "a" * 129}),
        # Either the instance type or the instance requirements can be specified in the request, but not both.
        (
            "aws_ec2_launchtemplate",
            {
                "LaunchTemplateData": {
                    "InstanceType": "t3.micro",
                    "InstanceRequirements": REQUIREMENTS,
                }
            },
        ),
        # Invalid value ' cdkpf-probe-kp ' for keyName. It should be trimmed
        ("aws_ec2_keypair", {"KeyName": " my-key "}),
        ("aws_ec2_keypair", {"KeyName": "my-key "}),
        # Cannot use reserved security group name: default
        ("aws_ec2_securitygroup", _sg(GroupName="default")),
        # Group names may not be in the format sg-*.
        ("aws_ec2_securitygroup", _sg(GroupName="sg-cdkpfbad")),
        # Value (nnn...) for parameter GroupName is invalid. Length exceeds maximum of 255.
        ("aws_ec2_securitygroup", _sg(GroupName="n" * 256)),
        # The request must contain the parameter GroupDescription
        ("aws_ec2_securitygroup", {"GroupDescription": ""}),
        # Invalid rule description. Valid descriptions are strings less than 256 characters from the following set: ...
        (
            "aws_ec2_securitygroup",
            _ingress(IpProtocol="-1", Description="\u30c6\u30b9\u30c8\u7528"),
        ),
        ("aws_ec2_securitygroup", _ingress(IpProtocol="-1", Description="a" * 256)),
        (
            "aws_ec2_securitygroupingress",
            {"CidrIp": "10.0.0.0/16", "IpProtocol": "-1", "Description": "\u30c6\u30b9\u30c8"},
        ),
        # Invalid value 'esp' for IP protocol. Unknown protocol.
        ("aws_ec2_securitygroup", _ingress(IpProtocol="esp")),
        ("aws_ec2_securitygroup", _ingress(IpProtocol="")),
        ("aws_ec2_securitygroupingress", {"CidrIp": "10.0.0.0/16", "IpProtocol": "256"}),
    ],
)
def test_rejects(resource, props):
    assert _validate(resource, props) != []
