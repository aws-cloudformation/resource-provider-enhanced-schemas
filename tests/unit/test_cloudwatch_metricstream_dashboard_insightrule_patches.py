"""Manual patch constraints on AWS::CloudWatch::MetricStream, Dashboard and InsightRule."""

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


# ------------------------------------------------------------ MetricStream

METRIC_STREAM = {
    "type": "object",
    "allOf": [{"required": ["FirehoseArn", "RoleArn", "OutputFormat"]}],
    "properties": {
        "FirehoseArn": _STR,
        "Name": _STR,
        "OutputFormat": _STR,
        "RoleArn": _STR,
        "StatisticsConfigurations": _list(_ref("MetricStreamStatisticsConfiguration")),
    },
    "definitions": {
        "MetricStreamStatisticsConfiguration": _obj(
            AdditionalStatistics=_list({"type": "string"}),
            IncludeMetrics=_list(_ref("MetricStreamStatisticsMetric")),
        ),
        "MetricStreamStatisticsMetric": _obj(MetricName=_STR, Namespace=_STR),
    },
}

METRICS = [{"Namespace": "AWS/EC2", "MetricName": "CPUUtilization"}]


def _stream(output_format="json", **props):
    return {
        "FirehoseArn": "arn:aws:firehose:us-east-1:123456789012:deliverystream/stream",
        "RoleArn": "arn:aws:iam::123456789012:role/metric-stream",
        "OutputFormat": output_format,
        **props,
    }


def _statistics(*statistics, output_format="json", metrics=METRICS):
    config = {"AdditionalStatistics": list(statistics), "IncludeMetrics": metrics}
    return _stream(output_format, StatisticsConfigurations=[config])


@pytest.fixture(scope="module")
def stream_schema():
    return _validator(METRIC_STREAM, "aws_cloudwatch_metricstream")


@pytest.mark.parametrize(
    "stream",
    [
        pytest.param(_stream(), id="no statistics"),
        pytest.param(_stream(Name="-esv_CW-1"), id="name"),
        pytest.param(_stream(StatisticsConfigurations=[]), id="empty configurations"),
        pytest.param(
            _statistics(
                "p99", "p99.999", "tm99", "tc99", "ts99", "wm99", "IQM", "TM(10%:90%)", "PR(:100)"
            ),
            id="json",
        ),
    ],
)
def test_metric_stream_valid(stream_schema, stream):
    assert list(stream_schema.iter_errors(stream)) == []


@pytest.mark.parametrize(
    "stream",
    [
        # Invalid request provided: Invalid Name
        pytest.param(_stream(Name="a.b"), id="dot in the name"),
        # Invalid request provided: AdditionalStatistics less than 1
        pytest.param(_statistics(), id="no additional statistics"),
        # Invalid request provided: IncludeMetrics less than 1
        pytest.param(_statistics("p99", metrics=[]), id="no metrics"),
        # Invalid request provided: Unsupported statistic Average for selected OutputFormat
        *[
            pytest.param(_statistics("p99", s), id=s)
            for s in ("Average", "Maximum", "Minimum", "SampleCount", "Sum")
        ],
    ],
)
def test_metric_stream_invalid(stream_schema, stream):
    assert list(stream_schema.iter_errors(stream))


# --------------------------------------------------------------- Dashboard

DASHBOARD = {"type": "object", "properties": {"DashboardBody": _STR, "DashboardName": _STR}}
BODY = '{"widgets":[]}'


@pytest.fixture(scope="module")
def dashboard_schema():
    return _validator(DASHBOARD, "aws_cloudwatch_dashboard")


@pytest.mark.parametrize(
    "dashboard",
    [
        pytest.param({"DashboardBody": BODY}, id="body"),
        pytest.param({"DashboardBody": f"\n  {BODY}"}, id="leading whitespace"),
        pytest.param({"DashboardBody": BODY, "DashboardName": "My_-1"}, id="name"),
        pytest.param({"DashboardBody": BODY, "DashboardName": "a" * 255}, id="255 characters"),
    ],
)
def test_dashboard_valid(dashboard_schema, dashboard):
    assert list(dashboard_schema.iter_errors(dashboard)) == []


@pytest.mark.parametrize(
    "dashboard",
    [
        # The field DashboardBody must be a valid JSON object
        pytest.param({"DashboardBody": "hello"}, id="text"),
        pytest.param({"DashboardBody": "[]"}, id="array"),
        pytest.param({"DashboardBody": "null"}, id="null"),
        # The value for field DashboardName contains invalid characters. It can only contain
        # alphanumerics, dash (-) and underscore (_).
        pytest.param({"DashboardBody": BODY, "DashboardName": "bad/name here"}, id="characters"),
        # The value for field DashboardName is too long. It must have length less than or equal
        # to 255.
        pytest.param({"DashboardBody": BODY, "DashboardName": "a" * 256}, id="256 characters"),
    ],
)
def test_dashboard_invalid(dashboard_schema, dashboard):
    assert list(dashboard_schema.iter_errors(dashboard))


# ------------------------------------------------------------- InsightRule

INSIGHT_RULE = {"type": "object", "properties": {"RuleBody": _STR, "RuleName": _STR}}


def _rule(name="my.rule-1_a", body='{"Schema":{}}'):
    return {"RuleName": name, "RuleBody": body}


@pytest.fixture(scope="module")
def insight_rule_schema():
    return _validator(INSIGHT_RULE, "aws_cloudwatch_insightrule")


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param(_rule(), id="rule"),
        pytest.param(_rule(name="e1"), id="two characters"),
        pytest.param(_rule(name="e" * 128), id="128 characters"),
        pytest.param(_rule(body='\n {"Schema":{}}'), id="leading whitespace"),
    ],
)
def test_insight_rule_valid(insight_rule_schema, rule):
    assert list(insight_rule_schema.iter_errors(rule)) == []


@pytest.mark.parametrize(
    "rule",
    [
        # INVALID_RULE_NAME: RuleName "pf ir probe" does not match the pattern:
        # [A-Za-z0-9][A-Za-z0-9\-\_\.]{0,126}[A-Za-z0-9]
        pytest.param(_rule(name="pf ir probe"), id="space"),
        pytest.param(_rule(name="bad/name"), id="slash"),
        pytest.param(_rule(name="a"), id="one character"),
        pytest.param(_rule(name="a-"), id="trailing dash"),
        pytest.param(_rule(name="e" * 129), id="129 characters"),
        # INVALID_RULE_BODY: The RuleBody could not be parsed.
        pytest.param(_rule(body="[]"), id="array"),
        pytest.param(_rule(body="null"), id="null"),
    ],
)
def test_insight_rule_invalid(insight_rule_schema, rule):
    assert list(insight_rule_schema.iter_errors(rule))
