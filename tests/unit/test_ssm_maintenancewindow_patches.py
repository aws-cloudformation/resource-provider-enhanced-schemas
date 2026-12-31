"""Manual patch constraints on AWS::SSM::MaintenanceWindow, MaintenanceWindowTarget and
MaintenanceWindowTask."""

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


WINDOW = _obj(EndDate=_STR, Schedule=_STR, ScheduleOffset={"type": "integer"}, StartDate=_STR)
WEEKLY = "cron(0 4 ? * SUN *)"


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({"Schedule": WEEKLY}, id="cron"),
        pytest.param({"Schedule": "rate(7 days)"}, id="rate"),
        pytest.param({"Schedule": "rate(7days)"}, id="rate without a space"),
        pytest.param({"Schedule": "rate(10 days)"}, id="rate ending in zero"),
        pytest.param({"Schedule": "Rate(7 days)"}, id="rate in another case"),
        pytest.param({"Schedule": "CRON(0 4 ? * SUN *)"}, id="cron in another case"),
        pytest.param({"Schedule": "at(2030-01-01T00:00:00)"}, id="at"),
        pytest.param({"Schedule": "cron(0 4 ? * TUE#3 *)", "ScheduleOffset": 1}, id="offset nth"),
        pytest.param({"Schedule": "cron(0 4 ? * FRIL *)", "ScheduleOffset": 6}, id="offset last"),
        pytest.param({"StartDate": "2030-01-01T00:00:00+09:00"}, id="start with an offset"),
        pytest.param({"StartDate": "2030-01-01T00:00:00+09"}, id="start with an hour offset"),
        pytest.param({"EndDate": "2031-01-01T00:00Z"}, id="end in UTC"),
    ],
)
def test_window_valid(props):
    assert _errors(WINDOW, "aws_ssm_maintenancewindow", {"Schedule": WEEKLY, **props}) == []


@pytest.mark.parametrize(
    "props",
    [
        # Schedule expressions must have the following syntax: rate(<number>\s?(minutes?|
        # hours?|days?)), cron(<cron_expression>) or at(yyyy-MM-dd'T'HH:mm:ss).
        pytest.param({"Schedule": "every day"}, id="not an expression"),
        pytest.param({"Schedule": "rate(1 weeks)"}, id="weeks"),
        pytest.param({"Schedule": "rate(7  days)"}, id="two spaces"),
        pytest.param({"Schedule": " rate(7 days) "}, id="outer spaces"),
        # Invalid schedule frequency.
        pytest.param({"Schedule": "rate(0 days)"}, id="zero rate"),
        # Invalid schedule at DateTime expression
        pytest.param({"Schedule": "at(2030-01-01T00:00:00Z)"}, id="at with a zone"),
        # An offset can't be added to the specified schedule.
        pytest.param({"Schedule": "cron(0 4 ? * * *)", "ScheduleOffset": 1}, id="offset daily"),
        pytest.param({"Schedule": "rate(7 days)", "ScheduleOffset": 1}, id="offset rate"),
        # DateTime 2030-01-01T00:00:00 is malformed, format either must contain an offset
        pytest.param({"StartDate": "2030-01-01T00:00:00"}, id="start without an offset"),
        pytest.param({"StartDate": "2030-01-01"}, id="start date only"),
        pytest.param({"EndDate": "2030-01-01T00:00:00"}, id="end without an offset"),
    ],
)
def test_window_invalid(props):
    assert _errors(WINDOW, "aws_ssm_maintenancewindow", {"Schedule": WEEKLY, **props})


TARGET = {
    **_obj(ResourceType=_STR, Targets=_list({"$ref": "#/definitions/Targets"})),
    "definitions": {"Targets": _obj(Key=_STR, Values=_list(_STR))},
}


def _targets(*keys):
    return [{"Key": key, "Values": ["x"]} for key in keys]


@pytest.mark.parametrize(
    "resource_type, keys, valid",
    [
        pytest.param("INSTANCE", ["InstanceIds"], True, id="instance IDs"),
        pytest.param("INSTANCE", ["tag:a", "tag-key"], True, id="tags"),
        pytest.param("RESOURCE_GROUP", ["resource-groups:Name"], True, id="group"),
        pytest.param(
            "RESOURCE_GROUP",
            ["resource-groups:Name", "resource-groups:ResourceTypeFilters"],
            True,
            id="group and filters",
        ),
        # Target Type does not match with the provided target.
        pytest.param("INSTANCE", ["resource-groups:Name"], False, id="group on INSTANCE"),
        pytest.param("RESOURCE_GROUP", ["tag:Name"], False, id="tag on RESOURCE_GROUP"),
        pytest.param("RESOURCE_GROUP", ["InstanceIds"], False, id="IDs on RESOURCE_GROUP"),
        # Targets must be specified in one of the following formats: 1) 1 target with
        # "Key=InstanceIds" ...
        pytest.param("INSTANCE", ["InstanceIds", "tag:Name"], False, id="IDs and tag"),
        pytest.param("INSTANCE", ["InstanceIds", "InstanceIds"], False, id="IDs twice"),
    ],
)
def test_window_target(resource_type, keys, valid):
    props = {"ResourceType": resource_type, "Targets": _targets(*keys)}
    assert (_errors(TARGET, "aws_ssm_maintenancewindowtarget", props) == []) is valid


RUN_COMMAND = "MaintenanceWindowRunCommandParameters"
AUTOMATION = "MaintenanceWindowAutomationParameters"
LAMBDA = "MaintenanceWindowLambdaParameters"
STEP_FUNCTIONS = "MaintenanceWindowStepFunctionsParameters"
TASK = {
    **_obj(
        MaxConcurrency=_STR,
        MaxErrors=_STR,
        Targets=_list(_obj(Key=_STR, Values=_list(_STR))),
        TaskInvocationParameters=_obj(
            **{
                RUN_COMMAND: {"$ref": f"#/definitions/{RUN_COMMAND}"},
                AUTOMATION: {"type": "object"},
                LAMBDA: {"type": "object"},
                STEP_FUNCTIONS: {"type": "object"},
            }
        ),
        TaskType=_STR,
    ),
    "definitions": {RUN_COMMAND: _obj(NotificationConfig={"type": "object"}, ServiceRoleArn=_STR)},
}
LIMITS = {"MaxConcurrency": "1", "MaxErrors": "1"}
NOTIFICATION = {"NotificationArn": "arn:aws:sns:us-east-1:123456789012:t"}


def _task(task_type, *keys, params=None, **props):
    if keys:
        props["Targets"] = _targets(*keys)
    if params:
        props["TaskInvocationParameters"] = params
    return {"TaskType": task_type, **props}


@pytest.mark.parametrize(
    "props",
    [
        pytest.param(_task("RUN_COMMAND", "InstanceIds", **LIMITS), id="run command"),
        pytest.param(_task("RUN_COMMAND", "WindowTargetIds", **LIMITS), id="window targets"),
        pytest.param(_task("AUTOMATION"), id="automation without targets"),
        pytest.param(_task("AUTOMATION", "InstanceIds", **LIMITS), id="automation with targets"),
        pytest.param(_task("LAMBDA"), id="lambda without targets"),
        pytest.param(_task("STEP_FUNCTIONS"), id="step functions without targets"),
        pytest.param(
            _task("AUTOMATION", params={AUTOMATION: {"Parameters": {}}}), id="automation block"
        ),
        pytest.param(_task("LAMBDA", params={LAMBDA: {"Payload": "e30="}}), id="lambda block"),
        pytest.param(
            _task("STEP_FUNCTIONS", params={STEP_FUNCTIONS: {"Name": "x"}}),
            id="step functions block",
        ),
        pytest.param(
            _task(
                "RUN_COMMAND",
                "InstanceIds",
                params={RUN_COMMAND: {"Comment": "x"}, LAMBDA: {}, STEP_FUNCTIONS: {}},
                **LIMITS,
            ),
            id="empty block of another type",
        ),
        pytest.param(
            _task(
                "RUN_COMMAND",
                "InstanceIds",
                params={
                    RUN_COMMAND: {
                        "NotificationConfig": NOTIFICATION,
                        "ServiceRoleArn": "r",
                    }
                },
                **LIMITS,
            ),
            id="notification with role",
        ),
    ],
)
def test_window_task_valid(props):
    assert _errors(TASK, "aws_ssm_maintenancewindowtask", props) == []


@pytest.mark.parametrize(
    "props",
    [
        # For Run Command tasks, you must specify at least one resource as the target of the task.
        pytest.param(_task("RUN_COMMAND"), id="run command without targets"),
        pytest.param(_task("RUN_COMMAND", Targets=[]), id="run command with empty targets"),
        # tag:Name is an invalid window task target type, use WindowTargetIds or InstanceIds.
        pytest.param(_task("RUN_COMMAND", "tag:Name", **LIMITS), id="tag target"),
        # Max Concurrency must be a number greater than 0, or a percentage between 1 and 100
        pytest.param(_task("RUN_COMMAND", "InstanceIds", MaxErrors="1"), id="no MaxConcurrency"),
        # Max Errors must be a number of at least 0, or a percentage between 0 and 100
        pytest.param(_task("RUN_COMMAND", "InstanceIds", MaxConcurrency="1"), id="no MaxErrors"),
        pytest.param(_task("AUTOMATION", "InstanceIds"), id="automation without limits"),
        pytest.param(_task("LAMBDA", "InstanceIds"), id="lambda without limits"),
        # Maintenance window tasks without targets do not support MaxConcurrency values.
        pytest.param(_task("AUTOMATION", MaxConcurrency="1"), id="MaxConcurrency alone"),
        # Maintenance window tasks without targets do not support MaxErrors values.
        pytest.param(_task("AUTOMATION", MaxErrors="1"), id="MaxErrors alone"),
        # Task Invocation Parameters must contain an entry only for the Task Type specified in
        # the Window Task.
        pytest.param(
            _task(
                "RUN_COMMAND",
                "InstanceIds",
                params={AUTOMATION: {"Parameters": {}}},
                **LIMITS,
            ),
            id="automation block on run command",
        ),
        pytest.param(
            _task(
                "RUN_COMMAND",
                "InstanceIds",
                params={LAMBDA: {"Payload": "e30="}},
                **LIMITS,
            ),
            id="lambda block on run command",
        ),
        pytest.param(
            _task("AUTOMATION", params={RUN_COMMAND: {"Comment": "x"}}),
            id="run command block on automation",
        ),
        pytest.param(
            _task("LAMBDA", params={RUN_COMMAND: {"Comment": "x"}}),
            id="run command block on lambda",
        ),
        pytest.param(
            _task("STEP_FUNCTIONS", params={RUN_COMMAND: {"Comment": "x"}}),
            id="run command block on step functions",
        ),
        # ServiceRoleArn of RunCommandInvocationParameter is required if NotificationConfig is
        # specified.
        pytest.param(
            _task(
                "RUN_COMMAND",
                "InstanceIds",
                params={RUN_COMMAND: {"NotificationConfig": NOTIFICATION}},
                **LIMITS,
            ),
            id="notification without role",
        ),
    ],
)
def test_window_task_invalid(props):
    assert _errors(TASK, "aws_ssm_maintenancewindowtask", props)
