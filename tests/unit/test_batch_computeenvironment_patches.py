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


ROLE = "arn:aws:iam::123456789012:role/r"
EKS_EC2 = {"AllocationStrategy": "BEST_FIT_PROGRESSIVE"}


def _spot(**kw):
    return _ec2(**{"Type": "SPOT", "AllocationStrategy": "SPOT_CAPACITY_OPTIMIZED", **kw})


def _lt(**kw):
    return _ec2(InstanceTypes=["c5", "m5"], LaunchTemplate=kw)


def _override(**kw):
    return _lt(LaunchTemplateId="lt-1", Overrides=[kw])


def _unmanaged(**kw):
    return {"Type": "UNMANAGED", "ServiceRole": ROLE, **kw}


@pytest.mark.parametrize(
    "env",
    [
        pytest.param(_fargate(), id="fargate"),
        pytest.param(_fargate(Type="FARGATE_SPOT"), id="fargate spot"),
        pytest.param(_fargate(Type="fargate"), id="lower-case fargate"),
        pytest.param(
            _fargate(InstanceTypes=[], Tags={}), id="fargate with empty instance types and tags"
        ),
        pytest.param(
            _fargate(Type="FARGATE_SPOT", InstanceTypes=[], Tags={}),
            id="fargate spot with empty instance types and tags",
        ),
        pytest.param(_ec2(), id="ec2"),
        pytest.param(_ec2(MinvCpus=0), id="min vcpus 0"),
        pytest.param(_ec2(BidPercentage=101), id="bid above 100 on ec2"),
        pytest.param(_ec2(BidPercentage=-1), id="negative bid on ec2"),
        pytest.param(_spot(BidPercentage=0), id="spot bid 0"),
        pytest.param(_spot(BidPercentage=100), id="spot bid 100"),
        pytest.param(
            _spot(AllocationStrategy="BEST_FIT", SpotIamFleetRole=ROLE),
            id="spot best fit with fleet role",
        ),
        pytest.param(
            _without(_spot(SpotIamFleetRole=ROLE), "AllocationStrategy"),
            id="spot best fit by default with fleet role",
        ),
        pytest.param(
            _spot(AllocationStrategy="spot_price_capacity_optimized"), id="lower-case spot strategy"
        ),
        pytest.param(
            _ec2(AllocationStrategy="BEST_FIT_PROGRESSIVE_ORDERED", InstanceTypes=["c5", "m5"]),
            id="ordered with families",
        ),
        pytest.param(
            _spot(AllocationStrategy="SPOT_CAPACITY_OPTIMIZED_PRIORITIZED", InstanceTypes=["m5"]),
            id="prioritized with families",
        ),
        pytest.param(
            _ec2(InstanceTypes=["c6g", "m7g.large", "a1.medium", "g5g.xlarge"]), id="graviton only"
        ),
        pytest.param(
            _ec2(InstanceTypes=["c5", "m7i-flex.large", "g5.xlarge", "inf2", "p4d.24xlarge"]),
            id="x86 only",
        ),
        pytest.param(_ec2(InstanceTypes=["default_arm64", "c6g"]), id="graviton with a bundle"),
        pytest.param(_ec2(InstanceTypes=["default_x86_64", "m5.large"]), id="x86 with a bundle"),
        pytest.param(
            _ec2(InstanceTypes=["p6e-gb200.36xlarge", "c6g.large"]),
            id="graviton with an unknown family",
        ),
        pytest.param(
            _without(
                _ec2(LaunchTemplate={"LaunchTemplateName": "lt"}), "Subnets", "SecurityGroupIds"
            ),
            id="launch template supplies the network",
        ),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version=""), id="version ''"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="1"), id="version '1'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="12"), id="version '12'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="١"), id="version '١'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="$Default"), id="version '$Default'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="$Latest"), id="version '$Latest'"),
        pytest.param(
            _lt(LaunchTemplateId="lt-1", LaunchTemplateName=""), id="blank name beside an id"
        ),
        pytest.param(
            _lt(LaunchTemplateId="", LaunchTemplateName="lt"), id="blank id beside a name"
        ),
        pytest.param(
            _lt(
                LaunchTemplateId="lt-1",
                Overrides=[
                    {"LaunchTemplateName": "lt-2", "TargetInstanceTypes": ["c5"]},
                    {"LaunchTemplateId": "lt-3", "TargetInstanceTypes": ["m5"]},
                ],
            ),
            id="overrides",
        ),
        pytest.param(
            _override(LaunchTemplateId="lt-2", LaunchTemplateName="", TargetInstanceTypes=["m5"]),
            id="override with a blank name",
        ),
        pytest.param(
            _override(LaunchTemplateId="", LaunchTemplateName="lt", TargetInstanceTypes=["m5"]),
            id="override with a blank id",
        ),
        pytest.param(_ec2(Ec2Configuration=[{"ImageType": "ECS_AL2023_NVIDIA"}]), id="ecs image"),
        pytest.param(
            _eks(_ec2(Ec2Configuration=[{"ImageType": "EKS_AL2023"}], **EKS_EC2)), id="eks"
        ),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="a" * 63), id="63-character namespace"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="my-kube-ns"), id="namespace my-kube-ns"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="kubejobs"), id="namespace kubejobs"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="default-x"), id="namespace default-x"),
        pytest.param(
            _eks(_ec2(**EKS_EC2), arn="arn:aws-cn:eks:cn-north-1:123456789012:cluster/c"),
            id="cluster ARN arn:aws-cn:eks:cn-north-1:123456789012:cluster/c",
        ),
        pytest.param(
            _eks(_ec2(**EKS_EC2), arn="arn:aws:EKS:us-east-1:123456789012:cluster/c"),
            id="cluster ARN arn:aws:EKS:us-east-1:123456789012:cluster/c",
        ),
        pytest.param(_unmanaged(UnmanagedvCpus=4), id="unmanaged"),
        pytest.param(
            _unmanaged(ComputeResources={"Type": "EC2", "MinvCpus": 0, "MaxvCpus": 1}),
            id="unmanaged with sparse compute resources",
        ),
        pytest.param(
            _eks(
                _unmanaged(
                    ServiceRole="arn:aws:iam::123456789012:role/aws-service-role/batch.amazonaws.com/AWSServiceRoleForBatch"
                )
            ),
            id="service-linked role on unmanaged eks",
        ),
        pytest.param(
            _unmanaged(ServiceRole="arn:aws:iam::123456789012:role/x-AWSServiceRoleForBatch"),
            id="role named like the service-linked role",
        ),
        pytest.param(
            {**_fargate(), "ComputeEnvironmentName": "my-ce_1", "State": "ENABLED"}, id="name"
        ),
        pytest.param({**_fargate(), "ComputeEnvironmentName": ""}, id="blank name"),
        pytest.param({**_fargate(), "ComputeEnvironmentName": "a" * 128}, id="128-character name"),
        pytest.param(
            _lt(
                LaunchTemplateId="lt-1",
                LaunchTemplateName="lt",
                Overrides=[{"LaunchTemplateId": "lt-2", "TargetInstanceTypes": ["m5"]}],
            ),
            id="launch template id and name beside overrides",
        ),
        pytest.param(
            _unmanaged(
                ComputeResources={
                    **_lt(LaunchTemplateId="lt-1", LaunchTemplateName="lt", Version="latest")[
                        "ComputeResources"
                    ],
                    "Type": "SPOT",
                    "AllocationStrategy": "BEST_FIT",
                    "MinvCpus": -1,
                    "BidPercentage": 101,
                    "InstanceTypes": ["c5.large", "c6g.large"],
                    "Ec2Configuration": [{"ImageType": "EKS_AL2023"}],
                }
            ),
            id="unmanaged ignores compute resources",
        ),
    ],
)
def test_valid(validator, env):
    assert list(validator.iter_errors(env)) == []


@pytest.mark.parametrize(
    "env",
    [
        pytest.param({**_fargate(), "ComputeEnvironmentName": "テスト用"}, id="name characters"),
        pytest.param({**_fargate(), "ComputeEnvironmentName": "a" * 129}, id="129-character name"),
        pytest.param(
            {**_fargate(), "ComputeEnvironmentName": "ce "}, id="name with a trailing space"
        ),
        pytest.param(_spot(BidPercentage=101), id="spot bid 101"),
        pytest.param(_spot(BidPercentage=-1), id="spot bid -1"),
        pytest.param(_ec2(MinvCpus=-1), id="negative min vcpus"),
        pytest.param({"Type": "MANAGED"}, id="managed without compute resources"),
        pytest.param({**_ec2(), "UnmanagedvCpus": 4}, id="unmanaged vcpus on managed"),
        pytest.param({**_ec2(), "UnmanagedvCpus": 0}, id="unmanaged vcpus 0 on managed"),
        pytest.param(
            _unmanaged(
                ServiceRole="arn:aws:iam::123456789012:role/aws-service-role/batch.amazonaws.com/AWSServiceRoleForBatch"
            ),
            id="service-linked role on unmanaged",
        ),
        pytest.param(_fargate(AllocationStrategy="BEST_FIT"), id="fargate AllocationStrategy"),
        pytest.param(_fargate(BidPercentage=0), id="fargate BidPercentage"),
        pytest.param(_fargate(DesiredvCpus=0), id="fargate DesiredvCpus"),
        pytest.param(_fargate(Ec2KeyPair=""), id="fargate Ec2KeyPair"),
        pytest.param(_fargate(ImageId=""), id="fargate ImageId"),
        pytest.param(_fargate(InstanceRole=""), id="fargate InstanceRole"),
        pytest.param(_fargate(InstanceTypes=["optimal"]), id="fargate InstanceTypes"),
        pytest.param(_fargate(LaunchTemplate={}), id="fargate LaunchTemplate"),
        pytest.param(_fargate(MinvCpus=0), id="fargate MinvCpus"),
        pytest.param(_fargate(PlacementGroup=""), id="fargate PlacementGroup"),
        pytest.param(_fargate(SpotIamFleetRole=""), id="fargate SpotIamFleetRole"),
        pytest.param(_fargate(Tags={"a": "b"}), id="fargate Tags"),
        pytest.param(_fargate(Type="FARGATE_SPOT", MinvCpus=0), id="fargate spot min vcpus"),
        pytest.param(_without(_ec2(), "InstanceRole"), id="ec2 without instance role"),
        pytest.param(_without(_spot(), "InstanceTypes"), id="spot without instance types"),
        pytest.param(_ec2(InstanceTypes=[]), id="empty instance types"),
        pytest.param(_without(_ec2(), "SecurityGroupIds"), id="ec2 without sgs"),
        pytest.param(_fargate(SecurityGroupIds=[]), id="fargate with empty sgs"),
        pytest.param(
            _without(_fargate(Type="FARGATE_SPOT"), "Subnets"), id="fargate spot without subnets"
        ),
        pytest.param(_without(_ec2(), "Subnets"), id="ec2 without subnets"),
        pytest.param(_fargate(Subnets=[]), id="empty subnets"),
        pytest.param(
            _without(_spot(), "AllocationStrategy"),
            id="spot best fit by default without fleet role",
        ),
        pytest.param(_spot(AllocationStrategy="BEST_FIT"), id="spot best fit without fleet role"),
        pytest.param(
            _spot(AllocationStrategy="BEST_FIT_PROGRESSIVE_ORDERED", InstanceTypes=["m5"]),
            id="ordered on spot",
        ),
        pytest.param(
            _spot(
                Type="spot", AllocationStrategy="best_fit_progressive_ordered", InstanceTypes=["m5"]
            ),
            id="lower-case ordered on spot",
        ),
        pytest.param(
            _ec2(AllocationStrategy="SPOT_CAPACITY_OPTIMIZED", InstanceTypes=["m5"]),
            id="SPOT_CAPACITY_OPTIMIZED on ec2",
        ),
        pytest.param(
            _ec2(AllocationStrategy="SPOT_PRICE_CAPACITY_OPTIMIZED", InstanceTypes=["m5"]),
            id="SPOT_PRICE_CAPACITY_OPTIMIZED on ec2",
        ),
        pytest.param(
            _ec2(AllocationStrategy="SPOT_CAPACITY_OPTIMIZED_PRIORITIZED", InstanceTypes=["m5"]),
            id="SPOT_CAPACITY_OPTIMIZED_PRIORITIZED on ec2",
        ),
        pytest.param(
            _ec2(Type="ec2", AllocationStrategy="SPOT_CAPACITY_OPTIMIZED"),
            id="spot strategy on lower-case ec2",
        ),
        pytest.param(_without(_spot(), "SecurityGroupIds"), id="spot without sgs"),
        pytest.param(_without(_spot(), "Subnets"), id="spot without subnets"),
        pytest.param(
            _ec2(AllocationStrategy="BEST_FIT_PROGRESSIVE_ORDERED", InstanceTypes=["optimal"]),
            id="ordered with optimal",
        ),
        pytest.param(
            _spot(
                AllocationStrategy="SPOT_CAPACITY_OPTIMIZED_PRIORITIZED",
                InstanceTypes=["default_x86_64"],
            ),
            id="prioritized with a bundle",
        ),
        pytest.param(_ec2(InstanceTypes=["c5.large", "c6g.large"]), id="mixed architectures"),
        pytest.param(_ec2(InstanceTypes=["m5", "g5g.xlarge"]), id="mixed with g5g"),
        pytest.param(
            _ec2(InstanceTypes=["m7i-flex.large", "a1.medium"]), id="mixed with a1 and flex"
        ),
        pytest.param(
            _lt(LaunchTemplateId="lt-1", LaunchTemplateName="lt"), id="launch template id and name"
        ),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="latest"), id="version 'latest'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="$latest"), id="version '$latest'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="$DEFAULT"), id="version '$DEFAULT'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version=" 1"), id="version ' 1'"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="1 "), id="version '1 '"),
        pytest.param(_lt(LaunchTemplateId="lt-1", Version="-0"), id="version '-0'"),
        pytest.param(
            _override(LaunchTemplateId="lt-2", LaunchTemplateName="x", TargetInstanceTypes=["m5"]),
            id="override id and name",
        ),
        pytest.param(_override(LaunchTemplateId="lt-2"), id="override without targets"),
        pytest.param(
            _override(LaunchTemplateId="lt-2", TargetInstanceTypes=[]),
            id="override with empty targets",
        ),
        pytest.param(_ec2(Ec2Configuration=[{"ImageType": "EKS_AL2023"}]), id="eks image on ecs"),
        pytest.param(
            _eks(_ec2(Ec2Configuration=[{"ImageType": "ECS_AL2023"}], **EKS_EC2)),
            id="ecs image on eks",
        ),
        pytest.param(_eks(_fargate()), id="eks on fargate"),
        pytest.param(_eks(_fargate(Type="FARGATE_SPOT")), id="eks on fargate spot"),
        pytest.param(_eks(_ec2()), id="eks without allocation strategy"),
        pytest.param(_eks(_without(_ec2(**EKS_EC2), "MinvCpus")), id="eks without min vcpus"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="default"), id="namespace 'default'"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="kube-system"), id="namespace 'kube-system'"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="CDKPF_Batch"), id="namespace 'CDKPF_Batch'"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="-batch"), id="namespace '-batch'"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="batch-"), id="namespace 'batch-'"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace=" batch"), id="namespace ' batch'"),
        pytest.param(_eks(_ec2(**EKS_EC2), namespace="a" * 64), id="64-character namespace"),
        pytest.param(
            _eks(_ec2(**EKS_EC2), arn=" arn:aws:eks:us-east-1:123456789012:cluster/c"),
            id="cluster ARN ' arn:aws:eks:us-east-1:123456789012:cluster/c'",
        ),
        pytest.param(
            _eks(_ec2(**EKS_EC2), arn="arn:aws:eks:us-east-1:123456789012:cluster/c "),
            id="cluster ARN 'arn:aws:eks:us-east-1:123456789012:cluster/c '",
        ),
        pytest.param(
            _eks(_ec2(**EKS_EC2), arn="arn:aws:eks:us-east-1:123456789012:cluster/"),
            id="cluster ARN 'arn:aws:eks:us-east-1:123456789012:cluster/'",
        ),
        pytest.param(
            _eks(_ec2(**EKS_EC2), arn="ARN:aws:eks:us-east-1:123456789012:cluster/c"),
            id="cluster ARN 'ARN:aws:eks:us-east-1:123456789012:cluster/c'",
        ),
        pytest.param(_eks(_ec2(**EKS_EC2), arn="my-cluster"), id="cluster name, not ARN"),
    ],
)
def test_invalid(validator, env):
    assert list(validator.iter_errors(env))
