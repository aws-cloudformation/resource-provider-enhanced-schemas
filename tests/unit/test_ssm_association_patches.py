"""Manual patch constraints on AWS::SSM::Association and DefaultHostManagementConfiguration."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _list(item):
    return {"type": "array", "items": item}


def _errors(base, resource_dir, instance):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return list(Validator(translate_custom_keywords(patched)).iter_errors(instance))


ASSOCIATION = {
    **_obj(
        ApplyOnlyAtCronInterval={"type": ["boolean", "string"]},
        AutomationTargetParameterName=_STR,
        DocumentVersion=_STR,
        Name=_STR,
        ScheduleExpression=_STR,
        ScheduleOffset={"type": "integer"},
        Targets=_list({"$ref": "#/definitions/Target"}),
    ),
    "definitions": {"Target": _obj(Key=_STR, Values=_list(_STR))},
}
TARGETS = [{"Key": "tag:Env", "Values": ["prod"]}]
THIRD_TUESDAY = "cron(0 0 ? * TUE#3 *)"


def _assoc(**props):
    return {"Name": "my-document", "Targets": TARGETS, **props}


def _schedule(expression, apply_only=None, offset=None):
    props = {"ScheduleExpression": expression}
    if apply_only is not None:
        props["ApplyOnlyAtCronInterval"] = apply_only
    if offset is not None:
        props["ScheduleOffset"] = offset
    return _assoc(**props)


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({"Name": "my-automation"}, id="no targets"),
        pytest.param(_assoc(Name="AWS-RunShellScript"), id="amazon document"),
        pytest.param(_assoc(DocumentVersion="1"), id="document version"),
        pytest.param(
            _assoc(Name="AWS-RunShellScript", DocumentVersion=""), id="empty document version"
        ),
        pytest.param(_assoc(AutomationTargetParameterName="InstanceId"), id="automation target"),
        pytest.param(_schedule("rate(30 minutes)"), id="rate"),
        pytest.param(_schedule("rate(1 hour)"), id="one hour"),
        pytest.param(_schedule("Rate(30 minutes)"), id="rate in another case"),
        pytest.param(_schedule("rate(030  minutes)"), id="rate with a leading zero and spaces"),
        pytest.param(_schedule("rate(30 minutes)", False), id="rate without apply only"),
        pytest.param(_schedule(THIRD_TUESDAY, True, 1), id="offset"),
        pytest.param(_schedule(THIRD_TUESDAY, "true", 1), id="offset with a string boolean"),
        pytest.param(_schedule("at(2030-01-01T00:00:00)", True), id="at"),
    ],
)
def test_association_valid(props):
    assert _errors(ASSOCIATION, "aws_ssm_association", props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Tag or InstanceIds values cannot contain null or empty string.
        pytest.param(_assoc(Targets=[{"Key": "tag:Env", "Values": [""]}]), id="empty tag value"),
        pytest.param(
            _assoc(Targets=[{"Key": "InstanceIds", "Values": [""]}]), id="empty instance ID"
        ),
        # Must specify both Automation Target Parameter Name and Targets
        pytest.param(
            {"Name": "my-automation", "AutomationTargetParameterName": "InstanceId"},
            id="automation target without targets",
        ),
        # Document version can not be used with Amazon document
        pytest.param(_assoc(Name="AWS-RunShellScript", DocumentVersion="1"), id="version"),
        # Document version can not be used with Amazon document
        pytest.param(
            _assoc(Name="AWS-RunShellScript", DocumentVersion="$DEFAULT"), id="default version"
        ),
        # Only schedule expressions of type rate, cron, and at are supported.
        pytest.param(_schedule("daily"), id="not an expression"),
        # ApplyOnlyAtCronInterval is not supported for No Schedule associations.
        pytest.param(_assoc(ApplyOnlyAtCronInterval=True), id="apply only without schedule"),
        # ApplyOnlyAtCronInterval is not supported for Rate Schedule associations.
        pytest.param(_schedule("rate(30 minutes)", True), id="apply only with rate"),
        # At Schedule Expression must be used with ApplyOnlyAtCronInterval = true
        pytest.param(_schedule("at(2030-01-01T00:00:00)"), id="at without apply only"),
        pytest.param(_schedule("at(2030-01-01T00:00:00)", False), id="at with apply only false"),
        # ScheduleOffset is not supported for non ApplyOnlyAtCronInterval associations.
        pytest.param(_schedule(THIRD_TUESDAY, None, 1), id="offset without apply only"),
        pytest.param(_schedule(THIRD_TUESDAY, False, 1), id="offset with apply only false"),
        # ScheduleOffset is valid with nth day of the week in the month cron expression only.
        pytest.param(_schedule("cron(0 0 ? * TUE *)", True, 1), id="offset with a weekly cron"),
    ],
)
def test_association_invalid(props):
    assert _errors(ASSOCIATION, "aws_ssm_association", props)


HOST_MANAGEMENT = _obj(CustomerManagedRoleArn=_STR, PermissionModel=_STR)
ROLE = "arn:aws:iam::123456789012:role/r"


@pytest.mark.parametrize(
    "props, valid",
    [
        pytest.param({"PermissionModel": "SERVICE_MANAGED"}, True, id="service managed"),
        pytest.param(
            {"PermissionModel": "SELF_MANAGED", "CustomerManagedRoleArn": ROLE},
            True,
            id="self managed",
        ),
        # RoleArn is required when PermissionModel is SELF_MANAGED
        pytest.param({"PermissionModel": "SELF_MANAGED"}, False, id="self managed without role"),
        # RoleArn must not be provided when PermissionModel is SERVICE_MANAGED
        pytest.param(
            {"PermissionModel": "SERVICE_MANAGED", "CustomerManagedRoleArn": ROLE},
            False,
            id="service managed with role",
        ),
    ],
)
def test_default_host_management(props, valid):
    errors = _errors(HOST_MANAGEMENT, "aws_ssm_defaulthostmanagementconfiguration", props)
    assert (errors == []) is valid
