"""Manual patch constraints on AWS::CloudWatch::Alarm."""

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


ALARM = {
    "type": "object",
    "properties": {
        "AlarmActions": _list(_STR),
        "AlarmName": _STR,
        "ComparisonOperator": _STR,
        "Dimensions": _list(_ref("Dimension")),
        "EvaluateLowSampleCountPercentile": _STR,
        "EvaluationCriteria": {"type": "object"},
        "EvaluationPeriods": _INT,
        "ExtendedStatistic": _STR,
        "InsufficientDataActions": _list(_STR),
        "MetricName": _STR,
        "Metrics": _list(_ref("MetricDataQuery")),
        "Namespace": _STR,
        "OKActions": _list(_STR),
        "Period": _INT,
        "Statistic": _STR,
        "Threshold": {"type": "number"},
        "ThresholdMetricId": _STR,
        "TreatMissingData": _STR,
        "Unit": _STR,
    },
    "definitions": {
        "Dimension": _obj(Name=_STR, Value=_STR),
        "Metric": _obj(Dimensions=_list(_ref("Dimension")), MetricName=_STR, Namespace=_STR),
        "MetricDataQuery": _obj(
            Expression=_STR,
            Id=_STR,
            MetricStat=_ref("MetricStat"),
            Period=_INT,
            ReturnData={"type": "boolean"},
        ),
        "MetricStat": _obj(Metric=_ref("Metric"), Period=_INT, Stat=_STR),
    },
}

STOP = "arn:aws:automate:us-east-1:ec2:stop"
SNS = "arn:aws:sns:us-east-1:123456789012:topic"
INSTANCE = [{"Name": "InstanceId", "Value": "i-0123456789abcdef0"}]


def _without(props, *names):
    return {k: v for k, v in props.items() if k not in names}


def _alarm(*drop, **props):
    base = {
        "ComparisonOperator": "GreaterThanThreshold",
        "EvaluationPeriods": 1,
        "MetricName": "CPUUtilization",
        "Namespace": "AWS/EC2",
        "Period": 60,
        "Statistic": "Average",
        "Threshold": 1,
    }
    return {**_without(base, *drop), **props}


def _extended(statistic, **props):
    return _alarm("Statistic", ExtendedStatistic=statistic, **props)


def _stat(id_="m1", namespace="AWS/EC2", **props):
    metric = {"Namespace": namespace, "MetricName": "CPUUtilization"}
    return {"Id": id_, "MetricStat": {"Metric": metric, "Period": 60, "Stat": "Average"}, **props}


def _expression(expression, **props):
    return {"Id": "e1", "Expression": expression, **props}


def _metrics(*queries, **props):
    alarm = {
        "ComparisonOperator": "GreaterThanThreshold",
        "EvaluationPeriods": 1,
        "Metrics": list(queries),
        "Threshold": 1,
    }
    return {**alarm, **props}


def _band(operator):
    alarm = _metrics(
        _stat(), _expression("ANOMALY_DETECTION_BAND(m1, 2)"), ComparisonOperator=operator
    )
    return {**_without(alarm, "Threshold"), "ThresholdMetricId": "e1"}


@pytest.fixture(scope="module")
def alarm_schema():
    patched = apply_patches(json.loads(json.dumps(ALARM)), _load_manual("aws_cloudwatch_alarm"))
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "alarm",
    [
        pytest.param(_alarm(), id="statistic"),
        pytest.param(_alarm(Threshold=0), id="zero threshold"),
        pytest.param(_alarm(ComparisonOperator="GreaterThanOrEqualToThreshold"), id="gte"),
        pytest.param(_alarm(ComparisonOperator="LessThanThreshold"), id="lt"),
        pytest.param(_alarm(ComparisonOperator="LessThanOrEqualToThreshold"), id="lte"),
        pytest.param(_alarm(Namespace="Esv Probe/~x:y"), id="ASCII namespace with a colon inside"),
        pytest.param(_extended("p90", EvaluateLowSampleCountPercentile="ignore"), id="ignore"),
        pytest.param(_extended("p99", EvaluateLowSampleCountPercentile="evaluate"), id="eval"),
        pytest.param(_extended("p100"), id="p100"),
        pytest.param(_extended("p100.99"), id="p100.99"),
        pytest.param(_extended("p0.5"), id="p0.5"),
        pytest.param(_extended("tm90"), id="trimmed mean"),
        pytest.param(_band("GreaterThanUpperThreshold"), id="above the band"),
        pytest.param(_band("LessThanLowerThreshold"), id="below the band"),
        pytest.param(_band("LessThanLowerOrGreaterThanUpperThreshold"), id="outside the band"),
        pytest.param(
            _metrics(_stat("search1", ReturnData=False), _expression("search1*2")), id="metric math"
        ),
        pytest.param(_alarm(AlarmActions=[STOP], Dimensions=INSTANCE), id="EC2 action"),
        pytest.param(_alarm(AlarmActions=[SNS]), id="SNS action without dimensions"),
        pytest.param(
            _metrics(_stat(ReturnData=False), _expression("m1*2"), AlarmActions=[SNS]),
            id="SNS action on metric math",
        ),
    ],
)
def test_alarm_valid(alarm_schema, alarm):
    assert list(alarm_schema.iter_errors(alarm)) == []


@pytest.mark.parametrize(
    "alarm",
    [
        # Namespace must not be blank
        pytest.param(_alarm("Namespace"), id="no namespace"),
        # Period must not be null
        pytest.param(_alarm("Period"), id="no period"),
        # PutMetricAlarm request should have valid EvaluationPeriods parameter
        pytest.param(_alarm("EvaluationPeriods"), id="no evaluation periods"),
        # ComparisonOperator must be one of GreaterThanOrEqualToThreshold, GreaterThanThreshold,
        # LessThanThreshold, LessThanOrEqualToThreshold
        pytest.param(_alarm("ComparisonOperator"), id="no comparison operator"),
        # PutMetricAlarm request should have a Statistic parameter
        pytest.param(_alarm("Statistic"), id="no statistic"),
        # PutMetricAlarm request should have valid Threshold parameter
        pytest.param(_alarm("Threshold"), id="gt without threshold"),
        pytest.param(
            _alarm("Threshold", ComparisonOperator="GreaterThanOrEqualToThreshold"),
            id="gte without threshold",
        ),
        pytest.param(
            _alarm("Threshold", ComparisonOperator="LessThanThreshold"), id="lt without threshold"
        ),
        pytest.param(
            _alarm("Threshold", ComparisonOperator="LessThanOrEqualToThreshold"),
            id="lte without threshold",
        ),
        # ThresholdMetricId can only be used when ComparisonOperator is one of:
        # GreaterThanUpperThreshold, LessThanLowerOrGreaterThanUpperThreshold,
        # LessThanLowerThreshold
        pytest.param(_band("GreaterThanThreshold"), id="band with a standard operator"),
        # ComparisonOperators for ranges require ThresholdMetricId to be set
        pytest.param(
            _alarm(ComparisonOperator="LessThanLowerOrGreaterThanUpperThreshold"),
            id="outside the band without ThresholdMetricId",
        ),
        pytest.param(
            _alarm("Threshold", ComparisonOperator="GreaterThanUpperThreshold"),
            id="above the band without ThresholdMetricId",
        ),
        pytest.param(
            _alarm("Threshold", ComparisonOperator="LessThanLowerThreshold"),
            id="below the band without ThresholdMetricId",
        ),
        # Option Ignore is not supported. Supported options for parameter
        # EvaluateLowSampleCountPercentile are evaluate and ignore.
        pytest.param(_extended("p90", EvaluateLowSampleCountPercentile="Ignore"), id="Ignore"),
        # Option evaluateLowSampleCountPercentile can not be applied with statistic Average.
        # This option is enabled only for percentile statistics.
        pytest.param(_alarm(EvaluateLowSampleCountPercentile="ignore"), id="low samples, Average"),
        # The value p101 for parameter ExtendedStatistic is not supported.
        pytest.param(_extended("p101"), id="p101"),
        pytest.param(_extended("p101.5"), id="p101.5"),
        pytest.param(_extended("p110"), id="p110"),
        pytest.param(_extended("p200"), id="p200"),
        pytest.param(_extended("p1000"), id="p1000"),
        # The parameters MetricDataQuery Expression and MetricStat are mutually exclusive and you
        # have specified both.
        pytest.param(_metrics(_stat(Expression="m1*2")), id="Expression with MetricStat"),
        # Namespace must not contain Non-ASCII characters.
        pytest.param(_alarm(Namespace="テスト"), id="non-ASCII namespace"),
        pytest.param(_alarm(Namespace="Testテスト"), id="non-ASCII after the first character"),
        pytest.param(_metrics(_stat(namespace="テスト")), id="non-ASCII namespace in a query"),
        # MetricName must not contain Non-ASCII characters.
        pytest.param(_alarm(MetricName="テスト"), id="non-ASCII metric name"),
        # Invalid use of EC2 action. An EC2 action can only be used if the alarm is monitoring an
        # EC2 instance.
        *[
            pytest.param(
                _alarm(AlarmActions=[SNS, f"arn:aws:automate:us-east-1:ec2:{action}"]),
                id=f"{action} without dimensions",
            )
            for action in ("recover", "reboot", "stop", "terminate")
        ],
    ],
)
def test_alarm_invalid(alarm_schema, alarm):
    assert list(alarm_schema.iter_errors(alarm))
