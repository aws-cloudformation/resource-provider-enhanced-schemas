"""Manual patch constraints on target input, schedules and event buses of AWS::Events::Rule."""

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


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


BASE = {
    "type": "object",
    "properties": {
        "EventBusName": _STR,
        "EventPattern": {"type": ["string", "object"]},
        "ScheduleExpression": _STR,
        "Targets": _list(_ref("Target")),
    },
    "definitions": {
        "InputTransformer": _obj(
            InputPathsMap={"type": "object", "patternProperties": {"[a-zA-Z0-9]+": _STR}},
            InputTemplate=_STR,
        ),
        "Target": _obj(
            Arn=_STR,
            Id=_STR,
            Input=_STR,
            InputPath=_STR,
            InputTransformer=_ref("InputTransformer"),
        ),
    },
}

DEFAULT_BUS = "arn:aws:events:us-east-1:123456789012:event-bus/default"
EVENT_JSON = "<aws.events.event.json>"


def _target(**props):
    target = {"Id": "t1", "Arn": "arn:aws:lambda:us-east-1:123456789012:function:f", **props}
    return {"EventPattern": {"source": ["my.app"]}, "Targets": [target]}


def _transform(template, **paths):
    transformer = {"InputTemplate": template}
    if paths:
        transformer["InputPathsMap"] = paths
    return _target(InputTransformer=transformer)


@pytest.fixture(scope="module")
def rule():
    return _validator(BASE, "aws_events_rule")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param(_target(InputPath="$"), id="whole event"),
        pytest.param(_target(InputPath=""), id="empty path"),
        pytest.param(_target(InputPath="$.detail.a[0].b-c"), id="index"),
        pytest.param(_target(Input='"hello"'), id="json string"),
        pytest.param(_target(Input="  true"), id="json literal"),
        pytest.param(_target(Input='{"a": 1}'), id="json object"),
        pytest.param(
            _transform('"Instance <id_1-a> stopped"', **{"id_1-a": "$.detail.id"}), id="map"
        ),
        pytest.param(_transform("<id>", id="$.detail.id"), id="placeholder"),
        pytest.param(_transform(f'{{"e": {EVENT_JSON}}}'), id="event in an object"),
        pytest.param(_transform(f'\n {{"e": {EVENT_JSON}}}'), id="leading space"),
        pytest.param(_transform('"x"', a="$." + "a" * 254), id="longest path"),
        pytest.param(_transform('"x"', **{f"k{i}": "$.a" for i in range(100)}), id="100 paths"),
        pytest.param({"ScheduleExpression": "rate(5 minutes)"}, id="no bus"),
        pytest.param(
            {"ScheduleExpression": "rate(5 minutes)", "EventBusName": "default"}, id="default bus"
        ),
        pytest.param(
            {"ScheduleExpression": "rate(5 minutes)", "EventBusName": DEFAULT_BUS},
            id="default bus arn",
        ),
        pytest.param({"EventPattern": {}, "EventBusName": "custom"}, id="pattern on a custom bus"),
        pytest.param({"ScheduleExpression": "cron(0 20 * * ? *)"}, id="every day"),
        pytest.param({"ScheduleExpression": "cron(0 20 ? * 2#5 *)"}, id="fifth weekday"),
    ],
)
def test_rule_valid(rule, props):
    assert _errors(rule, props) == []


@pytest.mark.parametrize(
    "props",
    [
        # InputPath for target t1 is invalid.
        pytest.param(_target(InputPath="detail.state"), id="path without $"),
        pytest.param(_target(InputPath="$.detail['key']"), id="path with a quoted key"),
        pytest.param(_target(InputPath="$.detail.*"), id="path with a wildcard"),
        pytest.param(_target(InputPath="$..state"), id="path with a deep scan"),
        pytest.param(_transform('"x"', a="detail.state"), id="map without $"),
        pytest.param(_transform('"x"', a="$.detail['state']"), id="map with a quoted key"),
        pytest.param(_transform('"x"', a="$.detail.*"), id="map with a wildcard"),
        pytest.param(_transform('"x"', a="$..state"), id="map with a deep scan"),
        # JSON syntax error in input for target t1
        pytest.param(_target(Input="hello"), id="plain text input"),
        # Invalid InputTemplate for target t1 : [Source: (String)"Instance null changed state"; ...
        pytest.param(_transform("Instance <id> changed", id="$.id"), id="plain text template"),
        # InputTemplate for target t1 contains placeholder aws.events.event.json valid only for
        # JSON template.
        pytest.param(_transform(f'"event was {EVENT_JSON} today"'), id="event in a string"),
        pytest.param(_transform(f"[{EVENT_JSON}]"), id="event in an array"),
        # Map value must satisfy constraint: [Member must have length less than or equal to 256, ...]
        pytest.param(_transform('"x"', a="$." + "a" * 255), id="path too long"),
        # Map keys must satisfy constraint: [... regular expression pattern: [A-Za-z0-9\\_\\-]+]
        pytest.param(_transform('"x"', **{"aws.events.rule-arn": "$.a"}), id="map key"),
        # 1 validation error detected: ... at 'targets.1.member.inputTransformer.inputPathsMap'
        pytest.param(_transform('"x"', **{f"k{i}": "$.a" for i in range(101)}), id="101 paths"),
        # ScheduleExpression is supported only on the default event bus.
        pytest.param(
            {"ScheduleExpression": "rate(5 minutes)", "EventBusName": "custom"},
            id="schedule on a custom bus",
        ),
        pytest.param(
            {"EventPattern": {}, "ScheduleExpression": "rate(1 day)", "EventBusName": "custom"},
            id="schedule and pattern on a custom bus",
        ),
        pytest.param(
            {"EventPattern": {}, "ScheduleExpression": "", "EventBusName": "custom"},
            id="empty schedule on a custom bus",
        ),
        # Parameter ScheduleExpression is not valid.
        pytest.param({"ScheduleExpression": "cron(0 20 ? * ? *)"}, id="no day"),
        pytest.param({"ScheduleExpression": "cron(0 20 1#2 * ? *)"}, id="# in day of month"),
        pytest.param({"ScheduleExpression": "cron(0 20 ? * 2#6 *)"}, id="sixth weekday"),
    ],
)
def test_rule_invalid(rule, props):
    assert _errors(rule, props)
