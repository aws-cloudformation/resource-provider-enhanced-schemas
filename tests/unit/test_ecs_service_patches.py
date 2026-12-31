"""Manual patch constraints on AWS::ECS::Service."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}
_OBJ = {"type": "object"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "AvailabilityZoneRebalancing": _STR,
        "CapacityProviderStrategy": _list(_obj(Base=_INT, CapacityProvider=_STR, Weight=_INT)),
        "Cluster": _STR,
        "DeploymentConfiguration": _ref("DeploymentConfiguration"),
        "DeploymentController": _obj(Type=_STR),
        "DesiredCount": _INT,
        "LaunchType": _STR,
        "LoadBalancers": _list(_ref("LoadBalancer")),
        "NetworkConfiguration": _obj(AwsvpcConfiguration=_OBJ),
        "PlacementConstraints": _list(_ref("PlacementConstraint")),
        "PlacementStrategies": _list(_ref("PlacementStrategy")),
        "PlatformVersion": _STR,
        "Role": _STR,
        "SchedulingStrategy": _STR,
        "ServiceConnectConfiguration": _obj(
            Enabled=_BOOL, Namespace=_STR, Services=_list(_ref("ServiceConnectService"))
        ),
        "ServiceName": _STR,
        "ServiceRegistries": _list(_OBJ),
        "TaskDefinition": _STR,
    },
    "definitions": {
        "DeploymentConfiguration": _obj(
            DeploymentCircuitBreaker=_obj(Enable=_BOOL, Rollback=_BOOL),
            EarlySuccessCriteria=_obj(
                Enable=_BOOL, HealthyPercent=_INT, SourceServiceRevisionCleanup=_STR
            ),
            MaximumPercent=_INT,
            MinimumHealthyPercent=_INT,
            Strategy=_STR,
        ),
        "LoadBalancer": _obj(
            ContainerName=_STR, ContainerPort=_INT, LoadBalancerName=_STR, TargetGroupArn=_STR
        ),
        "PlacementConstraint": _obj(Expression=_STR, Type=_STR),
        "PlacementStrategy": _obj(Field=_STR, Type=_STR),
        "ServiceConnectClientAlias": _obj(DnsName=_STR, Port=_INT),
        "ServiceConnectService": _obj(
            ClientAliases=_list(_ref("ServiceConnectClientAlias")), PortName=_STR
        ),
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual("aws_ecs_service"))
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "service",
    [
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DesiredCount": 1,
            },
            id="fargate ok",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "ServiceName": "my-svc_1",
            },
            id="name ok",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
            },
            id="daemon ok",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "REPLICA",
                "DesiredCount": 2,
            },
            id="replica count",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "PlacementConstraints": [
                    {"Type": "memberOf", "Expression": "attribute:ecs.os-type == linux"}
                ],
            },
            id="daemon constraints",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "AvailabilityZoneRebalancing": "DISABLED",
            },
            id="daemon azr off",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "DeploymentConfiguration": {"MinimumHealthyPercent": 50, "MaximumPercent": 100},
            },
            id="daemon max 100",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "DeploymentConfiguration": {"MinimumHealthyPercent": 100, "MaximumPercent": 200},
            },
            id="100/200",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "DeploymentConfiguration": {"MinimumHealthyPercent": 50, "MaximumPercent": 100},
            },
            id="50/100",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentConfiguration": {"MinimumHealthyPercent": 99, "MaximumPercent": 100},
            },
            id="99/100",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "PlacementConstraints": [],
                "PlacementStrategies": [],
            },
            id="fargate constraints empty",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "LoadBalancers": [
                    {"LoadBalancerName": "pf-clb", "ContainerName": "app", "ContainerPort": 80}
                ],
            },
            id="ec2 clb",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "CapacityProviderStrategy": [{"CapacityProvider": "FARGATE", "Weight": 1}],
            },
            id="cps only",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "CapacityProviderStrategy": [],
            },
            id="lt + cps empty",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "CapacityProviderStrategy": [
                    {"CapacityProvider": "FARGATE", "Weight": 0},
                    {"CapacityProvider": "FARGATE_SPOT", "Weight": 1},
                ],
            },
            id="cps zero + one",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "CapacityProviderStrategy": [{"CapacityProvider": "FARGATE", "Base": 1}],
            },
            id="cps no weight",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "PlatformVersion": "1.4.0",
            },
            id="fargate platform",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlacementStrategies": [{"Type": "binpack", "Field": "MEMORY"}],
            },
            id="binpack MEMORY",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlacementStrategies": [
                    {"Type": "spread", "Field": "attribute:ecs.availability-zone"}
                ],
            },
            id="spread field",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlacementConstraints": [{"Type": "distinctInstance"}],
            },
            id="distinct",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "CODE_DEPLOY"},
                "LoadBalancers": [
                    {
                        "TargetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/tg/0123",
                        "ContainerName": "app",
                        "ContainerPort": 80,
                    }
                ],
            },
            id="codedeploy lb",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "EXTERNAL"},
            },
            id="external ok",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "ECS"},
                "DeploymentConfiguration": {
                    "DeploymentCircuitBreaker": {"Enable": True, "Rollback": True}
                },
            },
            id="ecs breaker",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "CODE_DEPLOY"},
                "LoadBalancers": [
                    {
                        "TargetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/tg/0123",
                        "ContainerName": "app",
                        "ContainerPort": 80,
                    }
                ],
                "DeploymentConfiguration": {
                    "DeploymentCircuitBreaker": {"Enable": False, "Rollback": False}
                },
            },
            id="codedeploy breaker off",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "Role": "arn:aws:iam::1:role/r",
                "LoadBalancers": [
                    {
                        "TargetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/tg/0123",
                        "ContainerName": "app",
                        "ContainerPort": 80,
                    }
                ],
            },
            id="role lb ec2",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "DeploymentConfiguration": {
                    "Strategy": "ROLLING",
                    "EarlySuccessCriteria": {
                        "Enable": True,
                        "HealthyPercent": 100,
                        "SourceServiceRevisionCleanup": "DEFERRED",
                    },
                },
            },
            id="rolling early",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "ServiceConnectConfiguration": {
                    "Enabled": True,
                    "Namespace": "ns",
                    "Services": [
                        {"PortName": "web", "ClientAliases": [{"Port": 80, "DnsName": "web.local"}]}
                    ],
                },
            },
            id="sc dns ok",
        ),
        # Strategy support can change, so it is a cfn-lint warning (#5289)
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "DeploymentConfiguration": {
                    "Strategy": "BLUE_GREEN",
                    "EarlySuccessCriteria": {
                        "Enable": True,
                        "HealthyPercent": 100,
                        "SourceServiceRevisionCleanup": "DEFERRED",
                    },
                },
            },
            id="bg early",
        ),
    ],
)
def test_accepts(validator, service):
    assert list(validator.iter_errors(service)) == []


@pytest.mark.parametrize(
    "service",
    [
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "ServiceName": "\u30c6\u30b9\u30c8\u7528",
            },
            id="name jp",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "DesiredCount": 2,
            },
            id="daemon count 2",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "DesiredCount": 0,
            },
            id="daemon count 0",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "PlacementStrategies": [{"Type": "spread", "Field": "instanceId"}],
            },
            id="daemon strategies",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "AvailabilityZoneRebalancing": "ENABLED",
            },
            id="daemon azr",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "SchedulingStrategy": "DAEMON",
                "DeploymentConfiguration": {"MinimumHealthyPercent": 50, "MaximumPercent": 101},
            },
            id="daemon max 101",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "DeploymentConfiguration": {"MinimumHealthyPercent": 101, "MaximumPercent": 200},
            },
            id="min 101",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "DeploymentConfiguration": {"MinimumHealthyPercent": 50, "MaximumPercent": 99},
            },
            id="max 99",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentConfiguration": {"MinimumHealthyPercent": 100, "MaximumPercent": 100},
            },
            id="100/100",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "PlacementConstraints": [
                    {"Type": "memberOf", "Expression": "attribute:ecs.instance-type =~ t3.*"}
                ],
            },
            id="fargate constraints",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "PlacementStrategies": [{"Type": "random"}],
            },
            id="fargate strategies",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "LoadBalancers": [
                    {"LoadBalancerName": "pf-clb", "ContainerName": "app", "ContainerPort": 80}
                ],
            },
            id="fargate clb",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "CapacityProviderStrategy": [{"CapacityProvider": "FARGATE", "Weight": 1}],
            },
            id="lt + cps",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "CapacityProviderStrategy": [
                    {"CapacityProvider": "FARGATE", "Weight": 0},
                    {"CapacityProvider": "FARGATE_SPOT", "Weight": 0},
                ],
            },
            id="cps all zero",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlatformVersion": "1.4.0",
            },
            id="ec2 platform",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "LoadBalancers": [
                    {
                        "ContainerName": "app",
                        "ContainerPort": 80,
                        "TargetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/tg/0123",
                        "LoadBalancerName": "my-clb",
                    }
                ],
            },
            id="lb both",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlacementStrategies": [{"Type": "binpack", "Field": "instanceId"}],
            },
            id="binpack instanceId",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlacementStrategies": [{"Type": "random", "Field": "cpu"}],
            },
            id="random field",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlacementStrategies": [
                    {"Type": "random"},
                    {"Type": "random"},
                    {"Type": "random"},
                    {"Type": "random"},
                    {"Type": "random"},
                    {"Type": "random"},
                ],
            },
            id="6 strategies",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "PlacementConstraints": [
                    {"Type": "distinctInstance", "Expression": "attribute:ecs.os-type == linux"}
                ],
            },
            id="distinct expr",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "ServiceRegistries": [{"RegistryArn": "arn:a"}, {"RegistryArn": "arn:b"}],
            },
            id="2 registries",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "CODE_DEPLOY"},
            },
            id="codedeploy no lb",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "EXTERNAL"},
                "LoadBalancers": [
                    {
                        "TargetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/tg/0123",
                        "ContainerName": "app",
                        "ContainerPort": 80,
                    }
                ],
            },
            id="external lb",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "EXTERNAL"},
            },
            id="external td",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "DeploymentController": {"Type": "EXTERNAL"},
                "DeploymentConfiguration": {
                    "DeploymentCircuitBreaker": {"Enable": True, "Rollback": True}
                },
            },
            id="external breaker",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "DeploymentController": {"Type": "CODE_DEPLOY"},
                "LoadBalancers": [
                    {
                        "TargetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/tg/0123",
                        "ContainerName": "app",
                        "ContainerPort": 80,
                    }
                ],
                "DeploymentConfiguration": {
                    "DeploymentCircuitBreaker": {"Enable": True, "Rollback": True}
                },
            },
            id="codedeploy breaker",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "EC2",
                "Role": "arn:aws:iam::1:role/r",
            },
            id="role no lb",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "Role": "arn:aws:iam::1:role/r",
                "LoadBalancers": [
                    {
                        "TargetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/tg/0123",
                        "ContainerName": "app",
                        "ContainerPort": 80,
                    }
                ],
            },
            id="role awsvpc",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "ServiceConnectConfiguration": {
                    "Enabled": True,
                    "Namespace": "ns",
                    "Services": [
                        {"PortName": "web", "ClientAliases": [{"Port": 80, "DnsName": "a b c"}]}
                    ],
                },
            },
            id="sc dns space",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "ServiceConnectConfiguration": {
                    "Enabled": True,
                    "Namespace": "ns",
                    "Services": [
                        {"PortName": "web", "ClientAliases": [{"Port": 80, "DnsName": "-a"}]}
                    ],
                },
            },
            id="sc dns leading -",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "ServiceConnectConfiguration": {
                    "Enabled": True,
                    "Namespace": "ns",
                    "Services": [
                        {
                            "PortName": "web",
                            "ClientAliases": [
                                {
                                    "Port": 80,
                                    "DnsName": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                }
                            ],
                        }
                    ],
                },
            },
            id="sc dns 128",
        ),
        pytest.param(
            {
                "Cluster": "c",
                "TaskDefinition": "td",
                "LaunchType": "FARGATE",
                "NetworkConfiguration": {"AwsvpcConfiguration": {"Subnets": ["subnet-1"]}},
                "ServiceConnectConfiguration": {
                    "Enabled": True,
                    "Namespace": "ns",
                    "Services": [
                        {
                            "PortName": "web",
                            "ClientAliases": [
                                {"Port": 80, "DnsName": "a"},
                                {"Port": 81, "DnsName": "b"},
                            ],
                        }
                    ],
                },
            },
            id="sc 2 aliases",
        ),
    ],
)
def test_rejects(validator, service):
    assert list(validator.iter_errors(service)) != []


def _alias(dns_name):
    return {
        "ServiceConnectConfiguration": {
            "Services": [{"PortName": "web", "ClientAliases": [{"Port": 80, "DnsName": dns_name}]}]
        }
    }


@pytest.mark.parametrize(
    ("service", "valid"),
    [
        ({"ServiceName": "n" * 255}, True),
        # ServiceName must match ^[a-zA-Z0-9\-_]{1,255}$, but was ...
        ({"ServiceName": "n" * 256}, False),
        (_alias("a" * 64), True),
        (_alias("a" * 64 + "." + "b" * 62), True),
        # The DNS name that you provided is invalid. ... Up to 127 characters are allowed.
        (_alias("a" * 65), False),
        (_alias("b." + "a" * 65), False),
        (_alias("a" * 49 + "." + "a" * 49 + "." + "a" * 28), False),
    ],
)
def test_name_length_boundaries(validator, service, valid):
    assert validator.is_valid(service) is valid
