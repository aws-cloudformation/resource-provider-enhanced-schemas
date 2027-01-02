"""Manual patch constraints on AWS::AutoScaling::ScheduledAction and lifecycle hooks, both
AWS::AutoScaling::LifecycleHook and the inline LifecycleHookSpecificationList."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


# --------------------------------------------------------- ScheduledAction

SCHEDULED_ACTION = _obj(
    DesiredCapacity=_INT,
    EndTime=_STR,
    MaxSize=_INT,
    MinSize=_INT,
    Recurrence=_STR,
    StartTime=_STR,
)
WEEKLY = "30 6 * * 2"


@pytest.fixture(scope="module")
def scheduled_action():
    return _validator(SCHEDULED_ACTION, "aws_autoscaling_scheduledaction")


@pytest.mark.parametrize(
    "action",
    [
        pytest.param({"MinSize": 0, "Recurrence": WEEKLY}, id="min size 0"),
        pytest.param({"MaxSize": 1, "Recurrence": WEEKLY}, id="max size only"),
        pytest.param(
            {"DesiredCapacity": 0, "StartTime": "2098-07-01T00:00:00Z"},
            id="desired capacity 0 at a start time",
        ),
        pytest.param(
            {"MaxSize": 1, "Recurrence": WEEKLY, "EndTime": "2099-01-01T00:00:00Z"},
            id="end time with recurrence",
        ),
        pytest.param(
            {
                "DesiredCapacity": 0,
                "StartTime": "2098-06-01T00:00:00Z",
                "EndTime": "2099-01-01T00:00:00Z",
            },
            id="end time with start time",
        ),
        pytest.param({"MaxSize": 1, "Recurrence": "0 6 * JUN MON"}, id="names"),
        pytest.param({"MaxSize": 1, "Recurrence": " 0  6 1 6 * "}, id="extra spaces"),
        pytest.param({"MaxSize": 0, "Recurrence": "0 6 * jun mon"}, id="lower-case names"),
        pytest.param({"MaxSize": 0, "Recurrence": "0,30 6-8 1 6 1-5"}, id="lists and ranges"),
        pytest.param({"MaxSize": 0, "Recurrence": "*/30 */6 1 6 *"}, id="steps"),
    ],
)
def test_scheduled_action_valid(scheduled_action, action):
    assert list(scheduled_action.iter_errors(action)) == []


@pytest.mark.parametrize(
    "action",
    [
        # Request requires one of "MinSize", "MaxSize", "DesiredCapacity"; none found
        pytest.param({"Recurrence": WEEKLY}, id="no size"),
        # Min size must be non-negative
        pytest.param({"MinSize": -1, "Recurrence": WEEKLY}, id="min size -1"),
        # Max size must be non-negative
        pytest.param({"MaxSize": -1, "Recurrence": WEEKLY}, id="max size -1"),
        # Desired capacity must be non-negative
        pytest.param({"DesiredCapacity": -1, "Recurrence": WEEKLY}, id="desired capacity -1"),
        # Scheduled start time must be specified for non-recurrent future group action
        pytest.param({"DesiredCapacity": 0, "EndTime": "2099-01-01T00:00:00Z"}, id="end time only"),
        # Given recurrence string: cron(30 6 * * 2) is invalid
        pytest.param({"MaxSize": 1, "Recurrence": "cron(30 6 * * 2)"}, id="cron wrapper"),
        # Given recurrence string: 30 6 ? * 2 is invalid
        pytest.param({"MaxSize": 1, "Recurrence": "30 6 ? * 2"}, id="question mark"),
        # Given recurrence string: 0 30 6 * * 2 is invalid
        pytest.param({"MaxSize": 1, "Recurrence": "0 30 6 * * 2"}, id="six fields"),
        # Given recurrence string: @daily is invalid
        pytest.param({"MaxSize": 1, "Recurrence": "@daily"}, id="alias"),
        # Given recurrence string: 0 6 1 6 is invalid
        pytest.param({"MaxSize": 1, "Recurrence": "0 6 1 6"}, id="four fields"),
    ],
)
def test_scheduled_action_invalid(scheduled_action, action):
    assert list(scheduled_action.iter_errors(action))


# --------------------------------------------------------- lifecycle hooks

HOOK = _obj(
    DefaultResult=_STR,
    HeartbeatTimeout=_INT,
    LifecycleHookName=_STR,
    LifecycleTransition=_STR,
    NotificationTargetARN=_STR,
    RoleARN=_STR,
)
GROUP = {
    "type": "object",
    "properties": {
        "HealthCheckType": _STR,
        "LifecycleHookSpecificationList": {
            "type": "array",
            "items": {"$ref": "#/definitions/LifecycleHookSpecification"},
        },
    },
    "definitions": {"LaunchTemplateSpecification": _obj(), "LifecycleHookSpecification": HOOK},
}
LAUNCHING = "autoscaling:EC2_INSTANCE_LAUNCHING"
TERMINATING = "autoscaling:EC2_INSTANCE_TERMINATING"
ROLE = "arn:aws:iam::123456789012:role/hook"
TOPIC = "arn:aws:sns:us-east-1:123456789012:topic"
QUEUE = "arn:aws-us-gov:sqs:us-gov-west-1:123456789012:queue"
FUNCTION = "arn:aws:lambda:us-east-1:123456789012:function:hook"


def _hook(**props):
    return {"LifecycleHookName": "h1", "LifecycleTransition": LAUNCHING, **props}


@pytest.fixture(scope="module")
def standalone():
    return _validator(HOOK, "aws_autoscaling_lifecyclehook")


@pytest.fixture(scope="module")
def inline():
    return _validator(GROUP, "aws_autoscaling_autoscalinggroup")


def _inline_errors(inline, *hooks):
    # The base has no launch source, which the group's requiredXor asks for.
    group = {"LaunchConfigurationName": "lc", "LifecycleHookSpecificationList": list(hooks)}
    return list(inline.iter_errors(group))


@pytest.mark.parametrize(
    "hook",
    [
        pytest.param(_hook(), id="no target"),
        pytest.param(_hook(HeartbeatTimeout=30, DefaultResult="ABANDON"), id="timeout 30"),
        pytest.param(
            _hook(HeartbeatTimeout=7200, DefaultResult="CONTINUE", LifecycleTransition=TERMINATING),
            id="timeout 7200",
        ),
        pytest.param(_hook(NotificationTargetARN=TOPIC, RoleARN=ROLE), id="topic with role"),
        pytest.param(_hook(NotificationTargetARN=QUEUE, RoleARN=ROLE), id="queue with role"),
        pytest.param(_hook(NotificationTargetARN=FUNCTION), id="function without role"),
        pytest.param(_hook(NotificationTargetARN=""), id="empty target"),
    ],
)
def test_lifecycle_hook_valid(standalone, inline, hook):
    assert list(standalone.iter_errors(hook)) == []
    assert _inline_errors(inline, hook) == []


@pytest.mark.parametrize(
    "hook",
    [
        # 'DefaultResult' must be one of: CONTINUE, ABANDON
        pytest.param(_hook(DefaultResult="TERMINATE"), id="default result"),
        pytest.param(_hook(DefaultResult="abandon"), id="default result case"),
        # 'LifecycleTransition' must be one of: autoscaling:EC2_INSTANCE_LAUNCHING,
        # autoscaling:EC2_INSTANCE_TERMINATING
        pytest.param(_hook(LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCH"), id="transition"),
        # HeartbeatTimeout must be between 30 and 7200 seconds
        pytest.param(_hook(HeartbeatTimeout=29), id="timeout 29"),
        pytest.param(_hook(HeartbeatTimeout=7201), id="timeout 7201"),
        # 'NotificationTargetARN' parameter required when 'RoleARN' parameter is specified
        pytest.param(_hook(RoleARN=ROLE), id="role without target"),
        # 'RoleARN' parameter required when 'NotificationTargetARN' parameter is specified
        pytest.param(_hook(NotificationTargetARN=TOPIC), id="topic without role"),
        pytest.param(_hook(NotificationTargetARN=QUEUE), id="queue without role"),
        # 'RoleARN' parameter should not be specified when 'NotificationTargetARN' is a Lambda
        # function. Remove 'RoleARN' from your request and try again.
        pytest.param(_hook(NotificationTargetARN=FUNCTION, RoleARN=ROLE), id="function with role"),
        # 'NotificationTargetARN' must be a valid ARN.
        pytest.param(_hook(NotificationTargetARN="topic", RoleARN=ROLE), id="target is not an ARN"),
        pytest.param(_hook(NotificationTargetARN=" "), id="blank target"),
        pytest.param(_hook(NotificationTargetARN=TOPIC.upper(), RoleARN=ROLE), id="upper-case ARN"),
        pytest.param(_hook(NotificationTargetARN=" " + TOPIC, RoleARN=ROLE), id="leading space"),
    ],
)
def test_lifecycle_hook_invalid(standalone, inline, hook):
    assert list(standalone.iter_errors(hook))
    assert _inline_errors(inline, hook)


def test_identical_inline_hooks_valid(inline):
    assert _inline_errors(inline, _hook(), _hook()) == []


@pytest.mark.parametrize(
    ("resource_dir", "path"),
    [
        ("aws_autoscaling_lifecyclehook", "/allOf"),
        (
            "aws_autoscaling_autoscalinggroup",
            "/definitions/LifecycleHookSpecification/allOf",
        ),
    ],
)
def test_target_conditions_ignore_references(resource_dir, path):
    # cfn-lint checks no pattern on a dynamic reference, so a condition that only asks for a
    # matching ARN would hold for every such target. Each condition must need a failed pattern.
    patches = {p["path"]: p["value"] for p in _load_manual(resource_dir)}
    for schema in patches[path]:
        assert "properties" not in schema["if"]
        assert "NotificationTargetARN" in schema["if"]["not"]["properties"]
