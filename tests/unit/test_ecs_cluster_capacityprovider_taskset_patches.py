"""Manual patch constraints on AWS::ECS::Cluster, CapacityProvider and TaskSet."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_BOOL = {"type": "boolean"}

CLUSTER = {
    "type": "object",
    "properties": {
        "ClusterName": _STR,
        "Configuration": {
            "type": "object",
            "properties": {
                "ExecuteCommandConfiguration": {"$ref": "#/definitions/ExecuteCommandConfiguration"}
            },
        },
    },
    "definitions": {
        "ExecuteCommandConfiguration": {
            "type": "object",
            "properties": {
                "LogConfiguration": {
                    "type": "object",
                    "properties": {
                        "CloudWatchEncryptionEnabled": _BOOL,
                        "CloudWatchLogGroupName": _STR,
                        "S3BucketName": _STR,
                    },
                },
                "Logging": _STR,
            },
        },
    },
}
CAPACITY_PROVIDER = {"type": "object", "properties": {"Name": _STR}}
TASK_SET = {"type": "object", "properties": {"LaunchType": _STR, "PlatformVersion": _STR}}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _exec(**config):
    return {"Configuration": {"ExecuteCommandConfiguration": config}}


@pytest.mark.parametrize(
    ("props", "ok"),
    [
        ({"ClusterName": "my-cluster_1"}, True),
        ({"ClusterName": ""}, True),
        ({"ClusterName": "a" * 255}, True),
        ({"ClusterName": "テスト用"}, False),
        ({"ClusterName": "a" * 256}, False),
        ({"ClusterName": "my.cluster"}, False),
        ({"ClusterName": "my cluster"}, False),
        (_exec(Logging="DEFAULT"), True),
        (_exec(Logging="OVERRIDE", LogConfiguration={"CloudWatchLogGroupName": "/pf"}), True),
        (_exec(Logging="OVERRIDE", LogConfiguration={"S3BucketName": "b"}), True),
        (_exec(Logging="OVERRIDE"), False),
        (_exec(Logging="OVERRIDE", LogConfiguration={}), False),
        (_exec(Logging="OVERRIDE", LogConfiguration={"CloudWatchEncryptionEnabled": True}), False),
        (_exec(Logging="DEFAULT", LogConfiguration={"CloudWatchLogGroupName": "/pf"}), False),
        (_exec(Logging="DEFAULT", LogConfiguration={}), False),
        (_exec(Logging="NONE", LogConfiguration={"CloudWatchLogGroupName": "/pf"}), False),
    ],
)
def test_cluster(props, ok):
    errors = list(_validator(CLUSTER, "aws_ecs_cluster").iter_errors(props))
    assert (errors == []) is ok


def test_override_log_target_is_required_or():
    # A plain anyOf reports an error when each target sits under its own Fn::If.
    ops = {op["path"]: op["value"] for op in _load_manual("aws_ecs_cluster")}
    (override, _) = ops["/definitions/ExecuteCommandConfiguration/allOf"]
    assert override["then"]["properties"]["LogConfiguration"] == {
        "requiredOr": ["CloudWatchLogGroupName", "S3BucketName"]
    }


@pytest.mark.parametrize(
    ("name", "ok"),
    [
        ("pf-cp", True),
        ("my_cp-1", True),
        ("", True),
        ("my-aws-cp", True),
        ("a" * 255, True),
        ("a" * 256, False),
        ("ecs-pf-cp", False),
        ("awscp", False),
        ("fargate-x", False),
        ("pf cp", False),
    ],
)
def test_capacity_provider_name(name, ok):
    errors = list(
        _validator(CAPACITY_PROVIDER, "aws_ecs_capacityprovider").iter_errors({"Name": name})
    )
    assert (errors == []) is ok


@pytest.mark.parametrize(
    ("props", "ok"),
    [
        ({"LaunchType": "EC2"}, True),
        ({"LaunchType": "FARGATE", "PlatformVersion": "1.4.0"}, True),
        ({"LaunchType": "EC2", "PlatformVersion": "1.4.0"}, False),
        ({"LaunchType": "EC2", "PlatformVersion": "LATEST"}, False),
    ],
)
def test_task_set_platform_version(props, ok):
    errors = list(_validator(TASK_SET, "aws_ecs_taskset").iter_errors(props))
    assert (errors == []) is ok
