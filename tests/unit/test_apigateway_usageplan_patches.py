"""Manual patch constraints on AWS::ApiGateway::UsagePlan and ApiKey."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer", "minimum": 0}


def _obj(**props):
    return {"type": "object", "properties": props}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


# --------------------------------------------------------------- UsagePlan

USAGE_PLAN = {
    "type": "object",
    "properties": {
        "ApiStages": {"type": "array", "items": {"$ref": "#/definitions/ApiStage"}},
        "Quota": {"$ref": "#/definitions/QuotaSettings"},
    },
    "definitions": {
        "ApiStage": _obj(Throttle={"type": "object"}),
        "QuotaSettings": _obj(Limit=_INT, Offset=_INT, Period=_STR),
    },
}


@pytest.fixture(scope="module")
def usage_plan():
    return _validator(USAGE_PLAN, "aws_apigateway_usageplan")


@pytest.mark.parametrize(
    "quota",
    [
        pytest.param({"Limit": 1, "Period": "DAY"}, id="without offset"),
        pytest.param({"Limit": 1, "Period": "DAY", "Offset": 0}, id="highest DAY offset"),
        pytest.param({"Limit": 1, "Period": "WEEK", "Offset": 6}, id="highest WEEK offset"),
        pytest.param({"Limit": 1, "Period": "MONTH", "Offset": 27}, id="highest MONTH offset"),
    ],
)
def test_usage_plan_quota_valid(usage_plan, quota):
    assert list(usage_plan.iter_errors({"Quota": quota})) == []


@pytest.mark.parametrize(
    "quota",
    [
        # Usage Plan quota limit must be a non-negative numeric
        pytest.param({"Limit": 0, "Period": "DAY"}, id="limit 0"),
        pytest.param({"Period": "DAY"}, id="without limit"),
        pytest.param({}, id="empty"),
        # Invalid Usage Plan quota period specified. Must be one of [DAY, WEEK, MONTH]
        pytest.param({"Limit": 100}, id="without period"),
        # Value 'day' at 'createUsagePlanInput.quota.period' failed to satisfy constraint:
        # Member must satisfy enum value set: [MONTH, WEEK, DAY]
        pytest.param({"Limit": 10, "Period": "day"}, id="lower-case period"),
        # Usage Plan quota offset must be zero in the DAY period
        pytest.param({"Limit": 10, "Period": "DAY", "Offset": 1}, id="DAY offset"),
        # Usage Plan quota offset must be between 0 and 6 inclusive in the WEEK period
        pytest.param({"Limit": 10, "Period": "WEEK", "Offset": 7}, id="WEEK offset"),
        # Usage Plan quota offset must be between 0 and 27 inclusive in the MONTH period
        pytest.param({"Limit": 10, "Period": "MONTH", "Offset": 28}, id="MONTH offset"),
    ],
)
def test_usage_plan_quota_invalid(usage_plan, quota):
    assert list(usage_plan.iter_errors({"Quota": quota}))


@pytest.mark.parametrize(
    "key, valid",
    [
        ("//GET", True),
        # Invalid method {resourcePath: badkey,method: } specified
        ("badkey", False),
    ],
)
def test_usage_plan_throttle_key(usage_plan, key, valid):
    assert usage_plan.is_valid({"ApiStages": [{"Throttle": {key: {}}}]}) is valid


# ------------------------------------------------------------------ ApiKey


@pytest.mark.parametrize(
    "length, valid",
    [
        (0, True),
        # API Key value should be at least 20 characters
        (19, False),
        (20, True),
        (128, True),
        # API Key value exceeds maximum size of 128 characters
        (129, False),
    ],
)
def test_api_key_value_length(length, valid):
    validator = _validator(_obj(Value=_STR), "aws_apigateway_apikey")
    assert validator.is_valid({"Value": "k" * length}) is valid
