"""Manual patch constraints on AWS::ApiGateway::Stage."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "AccessLogSetting": {"$ref": "#/definitions/AccessLogSetting"},
        "MethodSettings": {"type": "array", "items": {"$ref": "#/definitions/MethodSetting"}},
        "StageName": _STR,
        "Variables": {
            "type": "object",
            "patternProperties": {"[a-zA-Z0-9]+": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    "definitions": {
        "AccessLogSetting": {
            "type": "object",
            "properties": {"DestinationArn": _STR, "Format": _STR},
        },
        "MethodSetting": {
            "type": "object",
            "properties": {
                "CacheTtlInSeconds": {"type": "integer"},
                "HttpMethod": _STR,
                "MetricsEnabled": {"type": ["boolean", "string"]},
                "ResourcePath": _STR,
            },
        },
    },
}

LOG_GROUP = "arn:aws:logs:us-east-1:123456789012:log-group:access"
STREAM = "arn:aws:firehose:us-east-1:123456789012:deliverystream/"


def _setting(**props):
    return {"MethodSettings": [{"ResourcePath": "/*", "HttpMethod": "*", **props}]}


def _log(arn, fmt="$context.requestId"):
    return {"AccessLogSetting": {"DestinationArn": arn, "Format": fmt}}


@pytest.fixture(scope="module")
def stage():
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual("aws_apigateway_stage"))
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({}, id="empty"),
        pytest.param({"StageName": "a-B_1"}, id="stage name"),
        pytest.param({"StageName": "-"}, id="hyphen as stage name"),
        pytest.param({"Variables": {"a_1": "", "A": "a#b~c 1"}}, id="variables"),
        pytest.param(_setting(CacheTtlInSeconds=3600), id="highest cache TTL"),
        pytest.param(_setting(CacheTtlInSeconds=0), id="cache TTL 0"),
        *[
            pytest.param(_setting(HttpMethod=verb, MetricsEnabled=True), id=f"setting for {verb}")
            for verb in ("*", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT")
        ],
        pytest.param(_setting(HttpMethod="FOO"), id="unknown verb without a setting"),
        pytest.param(_setting(HttpMethod="FOO", MetricsEnabled=False), id="metrics disabled"),
        pytest.param(_log(LOG_GROUP), id="log group"),
        pytest.param({"StageName": "", **_log("", "")}, id="empty strings"),
        pytest.param(_log(STREAM + "amazon-apigateway-a"), id="delivery stream"),
        pytest.param(
            _log(LOG_GROUP, '{"id": "$context.extendedRequestId"}'), id="extended request id"
        ),
    ],
)
def test_stage_valid(stage, props):
    assert list(stage.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Stage name only allows a-zA-Z0-9_-
        pytest.param({"StageName": "bad stage"}, id="space in stage name"),
        # Invalid stage variable name: bad-key. Please use names with only word characters.
        pytest.param({"Variables": {"bad-key": "v"}}, id="hyphen in variable name"),
        # Invalid time-to-live setting, must be an integer no greater than 3600
        pytest.param(_setting(CacheTtlInSeconds=3601), id="cache TTL 3601"),
        # Invalid method setting path: /*/FOO/metrics/enabled. Must be one of: [...]
        pytest.param(_setting(HttpMethod="FOO", MetricsEnabled=True), id="setting for FOO"),
        pytest.param(_setting(HttpMethod="get", MetricsEnabled=True), id="setting for get"),
        pytest.param(_setting(HttpMethod="ANY", MetricsEnabled=True), id="setting for ANY"),
        pytest.param(_setting(HttpMethod="FOO", MetricsEnabled="true"), id="metrics as a string"),
        # Kinesis Firehose delivery stream name must begin with the characters
        # 'amazon-apigateway-': 'deliverystream/wrongprefix'
        pytest.param(_log(STREAM + "wrongprefix"), id="delivery stream name"),
        # Access Log format must include either $context.requestId or $context.extendedRequestId
        pytest.param(_log(LOG_GROUP, "hello"), id="format without a request id"),
        pytest.param(
            _log(LOG_GROUP, "$context.integration.requestId"), id="format with integration id"
        ),
    ],
)
def test_stage_invalid(stage, props):
    assert list(stage.iter_errors(props))
