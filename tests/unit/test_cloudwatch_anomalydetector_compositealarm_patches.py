"""Manual patch constraints on AWS::CloudWatch::AnomalyDetector and CompositeAlarm."""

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


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


# --------------------------------------------------------- AnomalyDetector

_METRIC = {
    "Dimensions": _list(_obj(Name=_STR, Value=_STR)),
    "MetricName": _STR,
    "Namespace": {"type": "string", "pattern": "[^:].*"},
}

ANOMALY_DETECTOR = {
    "type": "object",
    "properties": {
        **_METRIC,
        "MetricMathAnomalyDetector": _ref("MetricMathAnomalyDetector"),
        "SingleMetricAnomalyDetector": _ref("SingleMetricAnomalyDetector"),
        "Stat": _STR,
    },
    "definitions": {
        "Metric": _obj(**_METRIC),
        "MetricDataQuery": _obj(
            Expression=_STR,
            Id=_STR,
            MetricStat=_ref("MetricStat"),
            ReturnData={"type": "boolean"},
        ),
        "MetricMathAnomalyDetector": _obj(MetricDataQueries=_list(_ref("MetricDataQuery"))),
        "MetricStat": _obj(Metric=_ref("Metric"), Period=_INT, Stat=_STR),
        "SingleMetricAnomalyDetector": _obj(**_METRIC, Stat=_STR),
    },
}

TOP_LEVEL = {
    "Dimensions": [{"Name": "d", "Value": "a"}],
    "MetricName": "m",
    "Namespace": "Probe",
    "Stat": "Average",
}


def _single(namespace="Probe"):
    detector = {"Namespace": namespace, "MetricName": "m", "Stat": "Average"}
    return {"SingleMetricAnomalyDetector": detector}


def _math(count=2, namespace="Probe"):
    metric = {"Namespace": namespace, "MetricName": "m"}
    queries = [
        {
            "Id": "m1",
            "ReturnData": False,
            "MetricStat": {"Metric": metric, "Period": 60, "Stat": "Average"},
        },
        {"Id": "e1", "ReturnData": True, "Expression": "m1*2"},
    ]
    return {"MetricMathAnomalyDetector": {"MetricDataQueries": queries[:count]}}


@pytest.fixture(scope="module")
def detector_schema():
    return _validator(ANOMALY_DETECTOR, "aws_cloudwatch_anomalydetector")


@pytest.mark.parametrize(
    "detector",
    [
        pytest.param(TOP_LEVEL, id="top-level metric"),
        pytest.param({**TOP_LEVEL, "Namespace": "Esv:Probe"}, id="colon inside the namespace"),
        pytest.param(_single(), id="single metric"),
        pytest.param(_math(), id="metric math"),
    ],
)
def test_anomaly_detector_valid(detector_schema, detector):
    assert list(detector_schema.iter_errors(detector)) == []


@pytest.mark.parametrize(
    "detector",
    [
        # Either of [SingleMetricAnomalyDetector, single metric attributes] can be set, but they
        # cannot be set together
        *[
            pytest.param({**_single(), k: v}, id=f"single metric with {k}")
            for k, v in TOP_LEVEL.items()
        ],
        # Either of [single metric attributes, MetricMathAnomalyDetector] can be set, but they
        # cannot be set together
        *[
            pytest.param({**_math(), k: v}, id=f"metric math with {k}")
            for k, v in TOP_LEVEL.items()
        ],
        # Either single metric attributes, SingleMetricAnomalyDetector or
        # MetricMathAnomalyDetector can be set, found MetricMathAnomalyDetector,
        # SingleMetricAnomalyDetector.
        pytest.param({**_single(), **_math()}, id="single metric with metric math"),
        # The MetricDataQueries list in MetricMathAnomalyDetector contains a single metric, please
        # use SingleMetricAnomalyDetector instead
        pytest.param(_math(count=1), id="one query"),
        # Invalid MetricDataQueries.
        pytest.param(_math(count=0), id="no queries"),
        # Value ':bad' at 'singleMetricAnomalyDetector.namespace' failed to satisfy constraint:
        # Member must satisfy regular expression pattern: [^:].*
        pytest.param({**TOP_LEVEL, "Namespace": ":bad"}, id="top-level namespace"),
        pytest.param(_single(namespace=":bad"), id="single metric namespace"),
        pytest.param(_math(namespace=":bad"), id="metric math namespace"),
    ],
)
def test_anomaly_detector_invalid(detector_schema, detector):
    assert list(detector_schema.iter_errors(detector))


# ---------------------------------------------------------- CompositeAlarm

COMPOSITE_ALARM = {
    "type": "object",
    "properties": {
        "ActionsSuppressor": _STR,
        "ActionsSuppressorExtensionPeriod": _INT,
        "ActionsSuppressorWaitPeriod": _INT,
        "AlarmRule": _STR,
    },
}


def _composite(suppressor=None, wait=None, extension=None):
    props = {
        "ActionsSuppressor": suppressor,
        "ActionsSuppressorWaitPeriod": wait,
        "ActionsSuppressorExtensionPeriod": extension,
    }
    return {"AlarmRule": "FALSE", **{k: v for k, v in props.items() if v is not None}}


@pytest.fixture(scope="module")
def composite_schema():
    return _validator(COMPOSITE_ALARM, "aws_cloudwatch_compositealarm")


@pytest.mark.parametrize(
    "alarm",
    [
        pytest.param(_composite(), id="no suppressor"),
        pytest.param(_composite("suppressor", 60, 60), id="alarm name"),
        pytest.param(
            _composite("arn:aws:cloudwatch:us-east-1:123456789012:alarm:suppressor", 0, 0),
            id="alarm ARN with zero periods",
        ),
        pytest.param(_composite("arn:aws:sns:x:suppressor", 0, 0), id="alarm named like an ARN"),
    ],
)
def test_composite_alarm_valid(composite_schema, alarm):
    assert list(composite_schema.iter_errors(alarm)) == []


@pytest.mark.parametrize(
    "alarm",
    [
        # ActionsSuppressorWaitPeriod must not be null
        pytest.param(_composite("suppressor", extension=60), id="no wait period"),
        # ActionsSuppressorExtensionPeriod must not be null
        pytest.param(_composite("suppressor", wait=60), id="no extension period"),
        # ActionsSuppressorWaitPeriod requires an ActionSuppressor
        pytest.param(_composite(wait=0), id="wait period alone"),
        # ActionsSuppressorExtensionPeriod requires an ActionSuppressor
        pytest.param(_composite(extension=60), id="extension period alone"),
    ],
)
def test_composite_alarm_invalid(composite_schema, alarm):
    assert list(composite_schema.iter_errors(alarm))
