"""Manual patch constraints on AWS::Batch::ComputeEnvironment."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_STRS = {"type": "array", "items": _STR}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


# The properties the patches touch, typed as in the registry schema, with the
# root allOf the existing manual patch replaces.
BASE = {
    "type": "object",
    "properties": {
        "ComputeEnvironmentName": _STR,
        "ComputeResources": _ref("ComputeResources"),
        "EksConfiguration": _ref("EksConfiguration"),
        "ServiceRole": _STR,
        "State": _STR,
        "Type": _STR,
        "UnmanagedvCpus": _INT,
    },
    "required": ["Type"],
    "definitions": {
        "ComputeResources": {
            "type": "object",
            "properties": {
                "AllocationStrategy": _STR,
                "BidPercentage": _INT,
                "DesiredvCpus": _INT,
                "Ec2Configuration": {"type": "array", "items": _ref("Ec2ConfigurationObject")},
                "Ec2KeyPair": _STR,
                "ImageId": _STR,
                "InstanceRole": _STR,
                "InstanceTypes": _STRS,
                "LaunchTemplate": _ref("LaunchTemplateSpecification"),
                "MaxvCpus": _INT,
                "MinvCpus": _INT,
                "PlacementGroup": _STR,
                "SecurityGroupIds": _STRS,
                "SpotIamFleetRole": _STR,
                "Subnets": _STRS,
                "Tags": {"type": "object"},
                "Type": _STR,
            },
            "required": ["Type", "MaxvCpus"],
        },
        "Ec2ConfigurationObject": {
            "type": "object",
            "properties": {"ImageType": _STR},
            "required": ["ImageType"],
        },
        "EksConfiguration": {
            "type": "object",
            "properties": {"EksClusterArn": _STR, "KubernetesNamespace": _STR},
            "required": ["EksClusterArn", "KubernetesNamespace"],
        },
        "LaunchTemplateSpecification": _obj(
            LaunchTemplateId=_STR,
            LaunchTemplateName=_STR,
            Overrides={"type": "array", "items": _ref("LaunchTemplateSpecificationOverride")},
            Version=_STR,
        ),
        "LaunchTemplateSpecificationOverride": _obj(
            LaunchTemplateId=_STR, LaunchTemplateName=_STR, TargetInstanceTypes=_STRS
        ),
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_batch_computeenvironment")
    )
    return Validator(translate_custom_keywords(patched))


def _fargate(**kw):
    cr = {"Type": "FARGATE", "MaxvCpus": 4, "Subnets": ["subnet-1"], "SecurityGroupIds": ["sg-1"]}
    cr.update(kw)
    return {"Type": "MANAGED", "ComputeResources": cr}


def _ec2(**kw):
    cr = {
        "Type": "EC2",
        "MaxvCpus": 4,
        "MinvCpus": 0,
        "InstanceTypes": ["optimal"],
        "InstanceRole": "ecsInstanceRole",
        "Subnets": ["subnet-1"],
        "SecurityGroupIds": ["sg-1"],
    }
    cr.update(kw)
    return {"Type": "MANAGED", "ComputeResources": cr}


def _without(env, *keys):
    for k in keys:
        del env["ComputeResources"][k]
    return env


def _eks(env, namespace="batch", arn="arn:aws:eks:us-east-1:123456789012:cluster/c"):
    env["EksConfiguration"] = {"EksClusterArn": arn, "KubernetesNamespace": namespace}
    return env


EKS_EC2 = {"AllocationStrategy": "BEST_FIT_PROGRESSIVE"}


@pytest.mark.parametrize(
    "env",
    [
        pytest.param(_fargate(), id="fargate"),
        pytest.param(_fargate(Type="FARGATE_SPOT"), id="fargate spot"),
        pytest.param(_fargate(Type="fargate"), id="lower-case fargate"),
        pytest.param(
            _fargate(SecurityGroupIds=[f"sg-{i}" for i in range(5)]), id="five security groups"
        ),
        pytest.param(_fargate(Subnets=[f"subnet-{i}" for i in range(16)]), id="16 subnets"),
        pytest.param(_ec2(), id="ec2"),
        pytest.param(_ec2(BidPercentage=0, MinvCpus=0), id="lowest bid"),
        pytest.param(
            _ec2(Type="SPOT", AllocationStrategy="SPOT_CAPACITY_OPTIMIZED", BidPercentage=100),
            id="spot capacity optimized without fleet role",
        ),
        pytest.param(
            _ec2(Type="SPOT", SpotIamFleetRole="arn:aws:iam::123456789012:role/f"),
            id="spot best fit with fleet role",
        ),
        pytest.param(
            _ec2(AllocationStrategy="BEST_FIT_PROGRESSIVE_ORDERED", InstanceTypes=["c5", "m5"]),
            id="ordered with families",
        ),
        pytest.param(
            _ec2(Type="SPOT", AllocationStrategy="spot_price_capacity_optimized"),
            id="lower-case spot strategy",
        ),
        pytest.param(_ec2(InstanceTypes=["c6g", "m7g.large", "a1.medium"]), id="graviton only"),
        pytest.param(
            _ec2(InstanceTypes=["c5", "m7i-flex.large", "g5.xlarge", "inf2", "p4d.24xlarge"]),
            id="x86 only",
        ),
        pytest.param(_ec2(InstanceTypes=["optimal", "c6g"]), id="graviton with optimal"),
        pytest.param(_ec2(InstanceTypes=["default_arm64", "c6g"]), id="graviton with a bundle"),
        pytest.param(
            _without(
                _ec2(LaunchTemplate={"LaunchTemplateName": "lt", "Version": "$Latest"}),
                "Subnets",
                "SecurityGroupIds",
            ),
            id="launch template supplies the network",
        ),
        pytest.param(
            _ec2(LaunchTemplate={"LaunchTemplateId": "lt-1", "Version": "12"}), id="numbered"
        ),
        pytest.param(
            _ec2(
                InstanceTypes=["c5", "m5"],
                LaunchTemplate={
                    "LaunchTemplateId": "lt-1",
                    "Version": "$Default",
                    "Overrides": [
                        {"LaunchTemplateName": "lt-2", "TargetInstanceTypes": ["c5"]},
                        {"LaunchTemplateId": "lt-3", "TargetInstanceTypes": ["m5"]},
                    ],
                },
            ),
            id="overrides",
        ),
        pytest.param(_ec2(Ec2Configuration=[{"ImageType": "ECS_AL2023_NVIDIA"}]), id="ecs image"),
        pytest.param(
            _eks(_ec2(Ec2Configuration=[{"ImageType": "EKS_AL2023"}], **EKS_EC2)), id="eks"
        ),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="a" * 63), id="63-character namespace"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="my-kube-ns"), id="kube inside the name"),
        pytest.param(
            {"Type": "UNMANAGED", "UnmanagedvCpus": 4, "ServiceRole": "arn:aws:iam::1:role/r"},
            id="unmanaged",
        ),
        pytest.param(
            {**_fargate(), "ComputeEnvironmentName": "my-ce_1", "State": "ENABLED"}, id="name"
        ),
    ],
)
def test_valid(validator, env):
    assert list(validator.iter_errors(env)) == []


@pytest.mark.parametrize(
    "env",
    [
        pytest.param({**_fargate(), "ComputeEnvironmentName": "テスト用"}, id="name characters"),
        pytest.param(_ec2(Type="SPOT", BidPercentage=101, SpotIamFleetRole="r"), id="bid 101"),
        pytest.param(_ec2(Type="SPOT", BidPercentage=-1, SpotIamFleetRole="r"), id="bid -1"),
        pytest.param(_ec2(MinvCpus=-1), id="negative min vcpus"),
        pytest.param({"Type": "MANAGED"}, id="managed without compute resources"),
        pytest.param({**_ec2(), "UnmanagedvCpus": 4}, id="unmanaged vcpus on managed"),
        pytest.param(
            {
                "Type": "UNMANAGED",
                "ServiceRole": "arn:aws:iam::123456789012:role/aws-service-role/"
                "batch.amazonaws.com/AWSServiceRoleForBatch",
            },
            id="service-linked role on unmanaged",
        ),
        pytest.param(_fargate(SecurityGroupIds=[f"sg-{i}" for i in range(6)]), id="six sgs"),
        pytest.param(
            _fargate(Type="FARGATE_SPOT", Subnets=[f"subnet-{i}" for i in range(17)]),
            id="17 subnets",
        ),
        pytest.param(_fargate(AllocationStrategy="BEST_FIT"), id="fargate allocation strategy"),
        pytest.param(_fargate(Type="FARGATE_SPOT", MinvCpus=0), id="fargate spot min vcpus"),
        pytest.param(_fargate(InstanceTypes=["optimal"]), id="fargate instance types"),
        pytest.param(_fargate(Tags={"a": "b"}), id="fargate tags"),
        pytest.param(_fargate(LaunchTemplate={"LaunchTemplateName": "lt"}), id="fargate lt"),
        pytest.param(_without(_ec2(), "InstanceRole"), id="ec2 without instance role"),
        pytest.param(_without(_ec2(Type="SPOT", SpotIamFleetRole="r"), "InstanceTypes"), id="spot"),
        pytest.param(_ec2(InstanceTypes=[]), id="empty instance types"),
        pytest.param(_without(_ec2(), "SecurityGroupIds"), id="ec2 without sgs"),
        pytest.param(_fargate(SecurityGroupIds=[]), id="fargate with empty sgs"),
        pytest.param(_without(_fargate(Type="FARGATE_SPOT"), "Subnets"), id="no subnets"),
        pytest.param(_without(_ec2(), "Subnets"), id="ec2 without subnets"),
        pytest.param(_ec2(Type="SPOT"), id="spot best fit by default without fleet role"),
        pytest.param(_ec2(Type="SPOT", AllocationStrategy="BEST_FIT"), id="spot best fit"),
        pytest.param(
            _ec2(
                Type="SPOT", AllocationStrategy="BEST_FIT_PROGRESSIVE_ORDERED", SpotIamFleetRole="r"
            ),
            id="ordered on spot",
        ),
        pytest.param(_ec2(AllocationStrategy="SPOT_CAPACITY_OPTIMIZED"), id="spot strategy on ec2"),
        pytest.param(
            _ec2(AllocationStrategy="SPOT_PRICE_CAPACITY_OPTIMIZED"), id="spot price on ec2"
        ),
        pytest.param(
            _ec2(AllocationStrategy="BEST_FIT_PROGRESSIVE_ORDERED"), id="ordered with optimal"
        ),
        pytest.param(
            _ec2(
                Type="SPOT",
                AllocationStrategy="SPOT_CAPACITY_OPTIMIZED_PRIORITIZED",
                InstanceTypes=["default_x86_64"],
            ),
            id="prioritized with a bundle",
        ),
        pytest.param(_ec2(InstanceTypes=["c5.large", "c6g.large"]), id="mixed architectures"),
        pytest.param(_ec2(InstanceTypes=["m5", "g5g.xlarge"]), id="mixed with g5g"),
        pytest.param(
            _ec2(LaunchTemplate={"LaunchTemplateId": "lt-1", "LaunchTemplateName": "lt"}),
            id="launch template id and name",
        ),
        pytest.param(
            _ec2(LaunchTemplate={"LaunchTemplateId": "lt-1", "Version": "latest"}), id="latest"
        ),
        pytest.param(
            _ec2(LaunchTemplate={"LaunchTemplateId": "lt-1", "Version": "$latest"}),
            id="lower-case $latest",
        ),
        pytest.param(
            _ec2(
                InstanceTypes=["c5"],
                LaunchTemplate={
                    "LaunchTemplateId": "lt-1",
                    "Overrides": [{"LaunchTemplateId": "lt-2", "LaunchTemplateName": "x"}],
                },
            ),
            id="override id and name",
        ),
        pytest.param(
            _ec2(
                LaunchTemplate={
                    "LaunchTemplateId": "lt-1",
                    "Overrides": [{"LaunchTemplateId": "x"}],
                }
            ),
            id="override without targets",
        ),
        pytest.param(
            _ec2(
                LaunchTemplate={
                    "LaunchTemplateId": "lt-1",
                    "Overrides": [
                        {"LaunchTemplateId": "x", "TargetInstanceTypes": [f"c{i}"]}
                        for i in range(11)
                    ],
                }
            ),
            id="11 overrides",
        ),
        pytest.param(
            _ec2(Ec2Configuration=[{"ImageType": "AMAZON_LINUX_2"}]), id="not an ecs image"
        ),
        pytest.param(_ec2(Ec2Configuration=[{"ImageType": "EKS_AL2023"}]), id="eks image on ecs"),
        pytest.param(_ec2(Ec2Configuration=[{"ImageType": "ecs_al2023"}]), id="lower-case image"),
        pytest.param(
            _eks(_ec2(Ec2Configuration=[{"ImageType": "ECS_AL2023"}], **EKS_EC2)),
            id="ecs image on eks",
        ),
        pytest.param(_eks(_fargate()), id="eks on fargate"),
        pytest.param(_eks(_fargate(Type="FARGATE_SPOT")), id="eks on fargate spot"),
        pytest.param(_eks(_ec2()), id="eks without allocation strategy"),
        pytest.param(_eks(_without(_ec2(**EKS_EC2), "MinvCpus")), id="eks without min vcpus"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="default"), id="default namespace"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="kube-system"), id="kube- namespace"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="CDKPF_Batch"), id="namespace characters"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="a" * 64), id="64-character namespace"),
        pytest.param(_eks(_ec2(**EKS_EC2), arn="my-cluster"), id="cluster name, not ARN"),
    ],
)
def test_invalid(validator, env):
    assert list(validator.iter_errors(env))
