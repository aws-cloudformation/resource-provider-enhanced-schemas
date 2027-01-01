"""Manual patch constraints on AWS::ApiGatewayV2::Stage, DomainName, Model and VpcLink."""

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


_LOG_SETTINGS = {"$ref": "#/definitions/AccessLogSettings"}

SCHEMAS = {
    "stage": {
        **_obj(
            StageName=_STR,
            StageVariables={"type": "object"},
            AccessLogSettings=_LOG_SETTINGS,
        ),
        "definitions": {"AccessLogSettings": _obj(DestinationArn=_STR, Format=_STR)},
    },
    "model": _obj(Name=_STR),
    "vpclink": _obj(SubnetIds={"type": "array", "items": _STR}),
}


def _log(fmt):
    arn = "arn:aws:logs:us-east-1:123456789012:log-group:x"
    return {"AccessLogSettings": {"DestinationArn": arn, "Format": fmt}}


def _errors(resource, instance):
    base = json.loads(json.dumps(SCHEMAS[resource]))
    patched = apply_patches(base, _load_manual(f"aws_apigatewayv2_{resource}"))
    return list(Validator(translate_custom_keywords(patched)).iter_errors(instance))


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        ("stage", {"StageName": "a-B_1"}),
        ("stage", {"StageName": "$default"}),
        ("stage", {"StageName": "$Default"}),
        ("stage", {"StageVariables": {"a_b": "v", "1": "v"}}),
        ("stage", {"StageVariables": {}}),
        ("stage", {"AccessLogSettings": {}}),
        ("stage", _log("$context.extendedRequestId $context.stage\n")),
        ("stage", _log(" $context.requestId")),
        ("model", {"Name": "1Pm3"}),
        ("model", {"Name": "pm\u00e9"}),
        ("vpclink", {"SubnetIds": ["subnet-0123456789abcdef0"]}),
    ],
)
def test_valid(resource, instance):
    assert _errors(resource, instance) == []


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        # Stage name only allows a-zA-Z0-9_
        ("stage", {"StageName": "a.b"}),
        ("stage", {"StageName": "a b"}),
        ("stage", {"StageName": " a"}),
        ("stage", {"StageName": "$foo"}),
        # Stage name cannot contain slashes
        ("stage", {"StageName": "a/b"}),
        # Invalid stage variable name: a-b.  Please use names with only word characters.
        ("stage", {"StageVariables": {"a-b": "v"}}),
        ("stage", {"StageVariables": {"a.b": "v"}}),
        # The following errors are found in Access Log Format: Access Log format must include
        # either $context.requestId or $context.extendedRequestId : '$context.stage'
        ("stage", _log("$context.stage")),
        ("stage", _log("$context.requestid")),
        ("stage", _log("")),
        # The following errors are found in Access Log Format: Access Log format must be single
        # line: '$context.requestId\n$context.stage'
        ("stage", _log("$context.requestId\n$context.stage")),
        ("stage", _log("$context.requestId\r$context.stage")),
        # Model name must be alphanumeric: p-m3
        ("model", {"Name": "p-m3"}),
        ("model", {"Name": "p_m3"}),
        ("model", {"Name": " pm3"}),
        ("model", {"Name": ""}),
        # SubnetIds for a vpc link cannot be empty
        ("vpclink", {"SubnetIds": []}),
    ],
)
def test_invalid(resource, instance):
    assert _errors(resource, instance)
