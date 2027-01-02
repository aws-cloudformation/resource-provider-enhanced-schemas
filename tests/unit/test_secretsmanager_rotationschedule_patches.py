"""Manual patch constraints on AWS::SecretsManager::RotationSchedule."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

_STR = {"type": "string"}

ROTATION_SCHEDULE = {
    "type": "object",
    "properties": {
        "HostedRotationLambda": {"$ref": "#/definitions/HostedRotationLambda"},
        "RotationLambdaARN": _STR,
        "RotationRules": {"$ref": "#/definitions/RotationRules"},
    },
    "definitions": {
        "HostedRotationLambda": {
            "type": "object",
            "properties": {
                "MasterSecretArn": _STR,
                "RotationType": _STR,
                "SuperuserSecretArn": _STR,
            },
        },
        "RotationRules": {
            "type": "object",
            "properties": {
                "AutomaticallyAfterDays": {"type": "integer"},
                "Duration": _STR,
                "ScheduleExpression": _STR,
            },
        },
    },
}

LAMBDA_ARN = "arn:aws:lambda:us-east-1:123456789012:function:rotate"
SECRET_ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:admin-AbCdEf"


@pytest.fixture(scope="module")
def schedule():
    validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})
    patched = apply_patches(
        json.loads(json.dumps(ROTATION_SCHEDULE)),
        _load_manual("aws_secretsmanager_rotationschedule"),
    )
    return validator(translate_custom_keywords(patched))


def _rules(**props):
    return {"RotationRules": props}


def _hosted(rotation_type, **props):
    return {"HostedRotationLambda": {"RotationType": rotation_type, **props}}


@pytest.mark.parametrize(
    "instance",
    [
        pytest.param({}, id="empty"),
        pytest.param({"RotationLambdaARN": LAMBDA_ARN}, id="lambda"),
        pytest.param({"RotationLambdaARN": f"{LAMBDA_ARN}:live"}, id="lambda alias"),
        pytest.param(
            {"RotationLambdaARN": "arn:aws-cn:lambda:cn-north-1:123456789012:function:rotate"},
            id="china lambda",
        ),
        pytest.param(_hosted("MySQLSingleUser"), id="hosted single user"),
        pytest.param(
            _hosted("MySQLMultiUser", SuperuserSecretArn=SECRET_ARN), id="hosted superuser"
        ),
        pytest.param(_hosted("MySQLMultiUser", MasterSecretArn=SECRET_ARN), id="hosted master"),
        pytest.param(
            _hosted("MySQLMultiUser", MasterSecretArn=SECRET_ARN, SuperuserSecretArn=""),
            id="master and empty superuser",
        ),
        pytest.param(
            _hosted("MySQLMultiUser", MasterSecretArn="", SuperuserSecretArn=SECRET_ARN),
            id="superuser and empty master",
        ),
        pytest.param({"RotationLambdaARN": ""}, id="empty ARN"),
        pytest.param(_rules(), id="empty rules"),
        pytest.param(_rules(Duration=""), id="empty duration alone"),
        pytest.param(_rules(AutomaticallyAfterDays=1), id="1 day"),
        pytest.param(_rules(AutomaticallyAfterDays=1000), id="1000 days"),
        pytest.param(_rules(AutomaticallyAfterDays=30, Duration="24h"), id="24h"),
        pytest.param(_rules(AutomaticallyAfterDays=30, Duration="01h"), id="01h"),
        pytest.param(_rules(ScheduleExpression="rate(1 days)", Duration="1h"), id="1h"),
        pytest.param(_rules(ScheduleExpression="rate(4 hours)"), id="rate 4 hours"),
        pytest.param(_rules(ScheduleExpression="rate(04 hours)"), id="rate 04 hours"),
        pytest.param(_rules(ScheduleExpression="rate(23 hours)"), id="rate 23 hours"),
        pytest.param(_rules(ScheduleExpression="rate(1 day)"), id="rate 1 day"),
        pytest.param(_rules(ScheduleExpression="rate(4 day)"), id="rate 4 day"),
        pytest.param(_rules(ScheduleExpression="rate(1000 days)"), id="rate 1000 days"),
        pytest.param(_rules(ScheduleExpression=" rate(4 hours)"), id="rate after a space"),
        pytest.param(_rules(ScheduleExpression="cron(0 8 1 * ? *)"), id="cron"),
        pytest.param(_rules(ScheduleExpression="cron(00 8 1 * ? *)"), id="cron minute 00"),
        pytest.param(
            _rules(AutomaticallyAfterDays=30, ScheduleExpression=""), id="days and empty expression"
        ),
    ],
)
def test_rotation_schedule_valid(schedule, instance):
    assert list(schedule.iter_errors(instance)) == []


@pytest.mark.parametrize(
    "instance",
    [
        # Invalid rotation Lambda ARN. Ensure the ARN matches format
        # arn:aws:lambda:us-east-1:<account>:function:<functionName>.
        pytest.param({"RotationLambdaARN": "rotate"}, id="function name"),
        pytest.param(
            {"RotationLambdaARN": "arn:aws:sns:us-east-1:123456789012:topic"}, id="topic ARN"
        ),
        # You can't specify both masterSecretArn and superuserSecretArn in the same Lambda
        # rotation function.
        pytest.param(
            _hosted("MySQLMultiUser", MasterSecretArn=SECRET_ARN, SuperuserSecretArn=SECRET_ARN),
            id="master and superuser",
        ),
        # Value '0' at 'rotationRules.automaticallyAfterDays' failed to satisfy constraint:
        # Member must have value greater than or equal to 1
        pytest.param(_rules(AutomaticallyAfterDays=0), id="0 days"),
        # Value '1001' at 'rotationRules.automaticallyAfterDays' failed to satisfy constraint:
        # Member must have value less than or equal to 1000
        pytest.param(_rules(AutomaticallyAfterDays=1001), id="1001 days"),
        # You cannot specify both rotation frequency and schedule expression together.
        pytest.param(
            _rules(AutomaticallyAfterDays=30, ScheduleExpression="rate(30 days)"),
            id="days and expression",
        ),
        # You must provide a schedule expression or rotation frequency when using the duration
        # option.
        pytest.param(_rules(Duration="2h"), id="duration alone"),
        # Duration must be at least 1 hour, at most 24 hour.
        pytest.param(_rules(AutomaticallyAfterDays=30, Duration="0h"), id="0h"),
        pytest.param(_rules(AutomaticallyAfterDays=30, Duration="25h"), id="25h"),
        # Rate in hour should be least 4 and less than 24.
        pytest.param(_rules(ScheduleExpression="rate(0 hours)"), id="rate 0 hours"),
        pytest.param(_rules(ScheduleExpression="rate(24 hours)"), id="rate 24 hours"),
        # Rate in day should be greater than 0 and less than 1000.
        pytest.param(_rules(ScheduleExpression="rate(1001 days)"), id="rate 1001 days"),
        # Invalid schedule expression.
        pytest.param(_rules(ScheduleExpression="rate(60 minutes)"), id="rate in minutes"),
        pytest.param(_rules(ScheduleExpression="cron(5 8 1 * ? *)"), id="cron minute 5"),
    ],
)
def test_rotation_schedule_invalid(schedule, instance):
    assert list(schedule.iter_errors(instance))


def test_rotation_schedule_secret_exclusion_names_both_properties():
    patches = {p["path"]: p["value"] for p in _load_manual("aws_secretsmanager_rotationschedule")}
    rules = patches["/definitions/HostedRotationLambda/allOf"]
    assert rules[-1]["then"]["dependentExcluded"] == {
        "MasterSecretArn": ["SuperuserSecretArn"],
        "SuperuserSecretArn": ["MasterSecretArn"],
    }
