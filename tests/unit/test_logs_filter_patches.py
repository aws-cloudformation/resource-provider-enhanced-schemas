"""Manual patch constraints on AWS::Logs::MetricFilter and AWS::Logs::SubscriptionFilter."""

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


METRIC_FILTER = {
    **_obj(
        FilterName=_STR,
        FilterPattern=_STR,
        MetricTransformations=_list({"$ref": "#/definitions/MetricTransformation"}),
    ),
    "definitions": {
        "MetricTransformation": _obj(
            DefaultValue={"type": "number"},
            Dimensions=_list({"$ref": "#/definitions/Dimension"}),
            MetricName=_STR,
            MetricNamespace=_STR,
            MetricValue=_STR,
        ),
        "Dimension": _obj(Key=_STR, Value=_STR),
    },
}

JSON_PATTERN = '{ $.a = "x" }'


def _metric(pattern="ERROR", name=None, **transformation):
    base = {"MetricName": "m", "MetricNamespace": "ns", "MetricValue": "1"}
    props = {
        "FilterPattern": pattern,
        "MetricTransformations": [{**base, **transformation}],
    }
    return {**props, "FilterName": name} if name else props


def _dims(value):
    return [{"Key": "d1", "Value": value}]


@pytest.mark.parametrize(
    "props",
    [
        pytest.param(_metric(), id="term"),
        pytest.param(_metric(""), id="empty pattern"),
        pytest.param(_metric(name="pf-filter"), id="filter name"),
        pytest.param(_metric(MetricName="pf-errors"), id="metric name"),
        pytest.param(_metric(MetricNamespace="My/AWS/x"), id="AWS/ not at the start"),
        pytest.param(_metric(DefaultValue=0), id="default value"),
        pytest.param(_metric(JSON_PATTERN, Dimensions=_dims("$.a")), id="dimension"),
        pytest.param(_metric(JSON_PATTERN, Dimensions=[], DefaultValue=0), id="no dimensions"),
        pytest.param(
            _metric("[ip, status]", Dimensions=_dims("$status"), MetricValue="$status"),
            id="space-delimited pattern",
        ),
        pytest.param(
            _metric(JSON_PATTERN, Dimensions=_dims("$.a"), MetricValue="$.b"), id="json pattern"
        ),
        pytest.param(_metric("[ip, status] "), id="bracket with a trailing space"),
    ],
)
def test_metric_filter_valid(props):
    assert _errors(METRIC_FILTER, "aws_logs_metricfilter", props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Member must satisfy regular expression pattern: [^:*]*
        pytest.param(_metric(name="pf:filter"), id="filter name colon"),
        pytest.param(_metric(name="pf*filter"), id="filter name asterisk"),
        # Member must satisfy regular expression pattern: [^:*$]*
        pytest.param(_metric(MetricName="pf:errors"), id="metric name colon"),
        pytest.param(_metric(MetricName="pf*x"), id="metric name asterisk"),
        pytest.param(_metric(MetricName="pf$x"), id="metric name dollar"),
        # Metric namespaces starting with AWS/ are reserved for AWS.
        pytest.param(_metric(MetricNamespace="AWS/Custom"), id="reserved namespace"),
        pytest.param(_metric(MetricNamespace="aws/Custom"), id="reserved namespace, lower case"),
        # If a filter pattern starts with '[' it must end with ']'
        pytest.param(_metric("[unclosed"), id="unclosed bracket"),
        # Invalid metric transformation: dimensions and default value are mutually
        # exclusive properties
        pytest.param(
            _metric(JSON_PATTERN, Dimensions=_dims("$.a"), DefaultValue=0),
            id="dimensions and default value",
        ),
        # Invalid metric transformation: dimension value must be valid selector
        pytest.param(_metric(JSON_PATTERN, Dimensions=_dims("literal")), id="literal dimension"),
        pytest.param(_metric(JSON_PATTERN, Dimensions=_dims(" $.a")), id="dimension with a space"),
        # The specified filter pattern does not support dimensions
        pytest.param(_metric("ERROR", Dimensions=_dims("$.a")), id="dimensions on a term"),
        pytest.param(_metric("", Dimensions=_dims("$.a")), id="dimensions on an empty pattern"),
        # The specified filter pattern requires metric values to be static numbers
        pytest.param(_metric("ERROR", MetricValue="$.latency"), id="value selector on a term"),
        pytest.param(_metric("%ERROR%", MetricValue="$.latency"), id="value selector on a regex"),
    ],
)
def test_metric_filter_invalid(props):
    assert _errors(METRIC_FILTER, "aws_logs_metricfilter", props)


SUBSCRIPTION_FILTER = _obj(DestinationArn=_STR, FilterPattern=_STR, RoleArn=_STR)
ROLE = "arn:aws:iam::123456789012:role/r"


def _arn(service, resource, partition="aws"):
    return f"arn:{partition}:{service}:us-east-1:123456789012:{resource}"


def _sub(arn, pattern="", **props):
    return {"DestinationArn": arn, "FilterPattern": pattern, **props}


@pytest.mark.parametrize(
    "props",
    [
        pytest.param(_sub(_arn("lambda", "function:f")), id="lambda"),
        pytest.param(_sub(_arn("kinesis", "stream/s"), RoleArn=ROLE), id="kinesis"),
        pytest.param(_sub(_arn("firehose", "deliverystream/d"), RoleArn=ROLE), id="firehose"),
        pytest.param(_sub(_arn("logs", "destination:d")), id="logs destination"),
        pytest.param(_sub(_arn("logs", "destination:d"), RoleArn=ROLE), id="destination and role"),
        pytest.param(_sub(_arn("lambda", "function:f"), "[a, b]"), id="closed bracket"),
    ],
)
def test_subscription_filter_valid(props):
    assert _errors(SUBSCRIPTION_FILTER, "aws_logs_subscriptionfilter", props) == []


@pytest.mark.parametrize(
    "props",
    [
        # If a filter pattern starts with '[' it must end with ']'
        pytest.param(_sub(_arn("lambda", "function:f"), "[unclosed"), id="unclosed bracket"),
        # destinationArn for vendor kinesis cannot be used without roleArn
        pytest.param(_sub(_arn("kinesis", "stream/s")), id="kinesis without role"),
        # destinationArn for vendor firehose cannot be used without roleArn
        pytest.param(_sub(_arn("firehose", "deliverystream/d")), id="firehose without role"),
        # destinationArn for vendor lambda cannot be used with roleArn
        pytest.param(_sub(_arn("lambda", "function:f"), RoleArn=ROLE), id="lambda with role"),
    ],
)
def test_subscription_filter_invalid(props):
    assert _errors(SUBSCRIPTION_FILTER, "aws_logs_subscriptionfilter", props)
