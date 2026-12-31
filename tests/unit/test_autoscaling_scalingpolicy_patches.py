"""Manual patch constraints on AWS::AutoScaling::ScalingPolicy."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_NUM = {"type": "number"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(name):
    return {"type": "array", "items": _ref(name)}


_PREDEFINED = _obj(PredefinedMetricType=_STR, ResourceLabel=_STR)
_QUERIES = _obj(MetricDataQueries=_list("MetricDataQuery"))

BASE = {
    "type": "object",
    "properties": {
        "AdjustmentType": _STR,
        "AutoScalingGroupName": _STR,
        "Cooldown": _STR,
        "EstimatedInstanceWarmup": _INT,
        "MetricAggregationType": _STR,
        "MinAdjustmentMagnitude": _INT,
        "PolicyType": _STR,
        "PredictiveScalingConfiguration": _ref("PredictiveScalingConfiguration"),
        "ScalingAdjustment": _INT,
        "StepAdjustments": _list("StepAdjustment"),
        "TargetTrackingConfiguration": _ref("TargetTrackingConfiguration"),
    },
    "definitions": {
        "CustomizedMetricSpecification": _obj(
            Dimensions={"type": "array"},
            MetricName=_STR,
            Metrics=_list("TargetTrackingMetricDataQuery"),
            Namespace=_STR,
            Period=_INT,
            Statistic=_STR,
            Unit=_STR,
        ),
        "MetricDataQuery": _obj(Expression=_STR, Id=_STR, MetricStat=_obj()),
        "PredefinedMetricSpecification": _PREDEFINED,
        "PredictiveScalingConfiguration": _obj(
            MaxCapacityBreachBehavior=_STR,
            MaxCapacityBuffer=_INT,
            MetricSpecifications=_list("PredictiveScalingMetricSpecification"),
        ),
        "PredictiveScalingCustomized": _QUERIES,
        "PredictiveScalingMetricSpecification": _obj(
            CustomizedCapacityMetricSpecification=_ref("PredictiveScalingCustomized"),
            CustomizedLoadMetricSpecification=_ref("PredictiveScalingCustomized"),
            CustomizedScalingMetricSpecification=_ref("PredictiveScalingCustomized"),
            PredefinedLoadMetricSpecification=_ref("PredictiveScalingPredefinedLoadMetric"),
            PredefinedMetricPairSpecification=_ref("PredictiveScalingPredefinedMetricPair"),
            PredefinedScalingMetricSpecification=_ref("PredictiveScalingPredefinedScalingMetric"),
            TargetValue=_NUM,
        ),
        "PredictiveScalingPredefinedLoadMetric": _PREDEFINED,
        "PredictiveScalingPredefinedMetricPair": _PREDEFINED,
        "PredictiveScalingPredefinedScalingMetric": _PREDEFINED,
        "StepAdjustment": _obj(
            MetricIntervalLowerBound=_NUM, MetricIntervalUpperBound=_NUM, ScalingAdjustment=_INT
        ),
        "TargetTrackingConfiguration": _obj(
            CustomizedMetricSpecification=_ref("CustomizedMetricSpecification"),
            PredefinedMetricSpecification=_ref("PredefinedMetricSpecification"),
            TargetValue=_NUM,
        ),
        "TargetTrackingMetricDataQuery": _obj(
            Expression=_STR, Id=_STR, MetricStat=_ref("TargetTrackingMetricStat"), Period=_INT
        ),
        "TargetTrackingMetricStat": _obj(Metric=_obj(), Period=_INT, Stat=_STR),
    },
}

STEP = [{"MetricIntervalLowerBound": 0, "ScalingAdjustment": 1}]
CPU = {"PredefinedMetricType": "ASGAverageCPUUtilization"}
LABEL = "app/lb/0123456789abcdef/targetgroup/tg/0123456789abcdef"
TRACKING = {"PredefinedMetricSpecification": CPU, "TargetValue": 50}
CUSTOM = {"MetricName": "m", "Namespace": "n", "Statistic": "Average"}
STAT = {"Metric": {"MetricName": "m", "Namespace": "n"}, "Stat": "Average"}
QUERY = {"Id": "m1", "MetricStat": STAT}

PAIR = {"PredefinedMetricPairSpecification": {"PredefinedMetricType": "ASGCPUUtilization"}}
SCALING = {"PredefinedScalingMetricSpecification": CPU}
LOAD = {"PredefinedLoadMetricSpecification": {"PredefinedMetricType": "ASGTotalCPUUtilization"}}
CUSTOM_SCALING = {"CustomizedScalingMetricSpecification": {"MetricDataQueries": [QUERY]}}
CUSTOM_LOAD = {"CustomizedLoadMetricSpecification": {"MetricDataQueries": [QUERY]}}
CAPACITY = {"CustomizedCapacityMetricSpecification": {"MetricDataQueries": [QUERY]}}


def _simple(**props):
    return {"AdjustmentType": "ChangeInCapacity", "ScalingAdjustment": 1, **props}


def _step(**props):
    return {
        "PolicyType": "StepScaling",
        "AdjustmentType": "ChangeInCapacity",
        "StepAdjustments": STEP,
        **props,
    }


def _tracking(config=None, **props):
    config = TRACKING if config is None else {"TargetValue": 50, **config}
    return {"PolicyType": "TargetTrackingScaling", "TargetTrackingConfiguration": config, **props}


def _customized(**metric):
    return _tracking({"CustomizedMetricSpecification": metric})


def _predictive(spec=PAIR, target=50, **config):
    return {
        "PolicyType": "PredictiveScaling",
        "PredictiveScalingConfiguration": {
            "MetricSpecifications": [{"TargetValue": target, **spec}],
            **config,
        },
    }


PREDICTIVE = _predictive()["PredictiveScalingConfiguration"]
SIMPLE = {"PolicyType": "SimpleScaling"}


@pytest.fixture(scope="module")
def policy_validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_autoscaling_scalingpolicy")
    )
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "policy",
    [
        pytest.param(_simple(), id="no policy type"),
        pytest.param(_simple(**SIMPLE, Cooldown="0"), id="simple"),
        pytest.param(_step(), id="step"),
        pytest.param(_tracking(), id="tracking"),
        pytest.param(_predictive(), id="predictive"),
        pytest.param(_simple(**SIMPLE, StepAdjustments=[]), id="empty steps on simple"),
        pytest.param(_tracking(StepAdjustments=[]), id="empty steps on tracking"),
        pytest.param(_predictive() | {"StepAdjustments": []}, id="empty steps on predictive"),
        pytest.param(_simple(StepAdjustments=[]), id="empty steps without type"),
        pytest.param(
            _step(MetricAggregationType="Average", EstimatedInstanceWarmup=0), id="step options"
        ),
        pytest.param(_step(Cooldown="60"), id="step with cooldown"),
        pytest.param(_predictive() | {"Cooldown": "60"}, id="predictive with cooldown"),
        pytest.param(_tracking(Cooldown="60"), id="tracking with cooldown"),
        pytest.param(
            _tracking(AdjustmentType="ChangeInCapacity"), id="tracking with adjustment type"
        ),
        pytest.param(_tracking(EstimatedInstanceWarmup=60), id="tracking warmup"),
        pytest.param(_simple(Cooldown="+5"), id="cooldown with plus sign"),
        pytest.param(_simple(Cooldown="-0"), id="cooldown -0"),
        pytest.param(
            {
                "AdjustmentType": "PercentChangeInCapacity",
                "ScalingAdjustment": 10,
                "MinAdjustmentMagnitude": 1,
            },
            id="magnitude 1 with percent",
        ),
        pytest.param(
            {"AdjustmentType": "ExactCapacity", "ScalingAdjustment": 0}, id="exact capacity 0"
        ),
        pytest.param(
            _step(
                AdjustmentType="ExactCapacity",
                StepAdjustments=[{"MetricIntervalUpperBound": 0, "ScalingAdjustment": 0}],
            ),
            id="exact capacity 0 in a step",
        ),
        pytest.param(_simple(ScalingAdjustment=-1), id="change by -1"),
        pytest.param(
            _tracking({"PredefinedMetricSpecification": CPU, "TargetValue": 0.1}),
            id="small target value",
        ),
        pytest.param(
            _tracking({"PredefinedMetricSpecification": CPU, "CustomizedMetricSpecification": {}}),
            id="predefined beside empty customized",
        ),
        pytest.param(
            _tracking(
                {
                    "PredefinedMetricSpecification": CPU,
                    "CustomizedMetricSpecification": {"Metrics": []},
                }
            ),
            id="predefined beside empty metrics",
        ),
        pytest.param(
            _tracking(
                {
                    "PredefinedMetricSpecification": CPU,
                    "CustomizedMetricSpecification": {"Dimensions": []},
                }
            ),
            id="predefined beside empty dimensions",
        ),
        pytest.param(
            _tracking(
                {
                    "PredefinedMetricSpecification": {
                        "PredefinedMetricType": "ALBRequestCountPerTarget",
                        "ResourceLabel": LABEL,
                    }
                }
            ),
            id="ALB metric with label",
        ),
        pytest.param(
            _customized(
                **CUSTOM, Unit="Percent", Period=60, Dimensions=[{"Name": "a", "Value": "b"}]
            ),
            id="customized metric, period 60",
        ),
        pytest.param(
            _customized(
                Metrics=[
                    {**QUERY, "MetricStat": {**STAT, "Period": 60}},
                    {"Id": "e1", "Expression": "m1/2", "Period": 60},
                ]
            ),
            id="metrics, period 60",
        ),
        pytest.param(
            _customized(Metrics=[QUERY], Dimensions=[]), id="metrics beside empty dimensions"
        ),
        pytest.param(_customized(**CUSTOM, Metrics=[]), id="metric beside empty metrics"),
        pytest.param(_predictive(target=0.1), id="small predictive target value"),
        pytest.param(_predictive({**SCALING, **LOAD}), id="predefined scaling and load"),
        *[
            pytest.param(
                _predictive({**spec, name: {"MetricDataQueries": []}}), id=f"{label} {name}"
            )
            for label, spec in [
                ("pair, empty", PAIR),
                ("scaling and load, empty", {**SCALING, **LOAD}),
            ]
            for name in [*CAPACITY, *CUSTOM_LOAD, *CUSTOM_SCALING]
        ],
        pytest.param(
            _predictive({**CUSTOM_SCALING, **CUSTOM_LOAD}), id="customized scaling and load"
        ),
        pytest.param(
            _predictive({**SCALING, **CUSTOM_LOAD}), id="predefined scaling, customized load"
        ),
        pytest.param(
            _predictive({**CUSTOM_SCALING, **CUSTOM_LOAD, **CAPACITY}),
            id="customized with capacity",
        ),
        pytest.param(
            _predictive({**SCALING, **CUSTOM_LOAD, **CAPACITY}),
            id="predefined scaling with capacity",
        ),
        pytest.param(
            _predictive(MaxCapacityBreachBehavior="IncreaseMaxCapacity", MaxCapacityBuffer=10),
            id="increase with buffer",
        ),
        pytest.param(
            _predictive(MaxCapacityBreachBehavior="IncreaseMaxCapacity", MaxCapacityBuffer=0),
            id="increase with buffer 0",
        ),
        pytest.param(
            _predictive(MaxCapacityBreachBehavior="HonorMaxCapacity"), id="honor without buffer"
        ),
    ],
)
def test_scaling_policy_valid(policy_validator, policy):
    assert list(policy_validator.iter_errors(policy)) == []


@pytest.mark.parametrize(
    "policy",
    [
        # You must specify an AdjustmentType for policy type: SimpleScaling
        pytest.param({"ScalingAdjustment": 1}, id="no type, no adjustment type"),
        # Scaling increment must be specified for a SimpleScaling policy
        pytest.param({"AdjustmentType": "ChangeInCapacity"}, id="no type, no adjustment"),
        # You must specify an AdjustmentType for policy type: SimpleScaling
        pytest.param({**SIMPLE, "ScalingAdjustment": 1}, id="simple without adjustment type"),
        # Scaling increment must be specified for a SimpleScaling policy
        pytest.param(
            {**SIMPLE, "AdjustmentType": "ChangeInCapacity"}, id="simple without adjustment"
        ),
        # TargetTrackingConfiguration is not supported for a SimpleScaling policy
        pytest.param(_simple(TargetTrackingConfiguration=TRACKING), id="no type with tracking"),
        # You can't specify PredictiveScalingConfiguration for policy type: SimpleScaling
        pytest.param(
            _simple(PredictiveScalingConfiguration=PREDICTIVE), id="no type with predictive"
        ),
        # Additional parameters specified for a SimpleScaling policy
        pytest.param(_simple(StepAdjustments=STEP), id="no type with steps"),
        # TargetTrackingConfiguration is not supported for a SimpleScaling policy
        pytest.param(
            _simple(**SIMPLE, TargetTrackingConfiguration=TRACKING), id="simple with tracking"
        ),
        # You can't specify PredictiveScalingConfiguration for policy type: SimpleScaling
        pytest.param(
            _simple(**SIMPLE, PredictiveScalingConfiguration=PREDICTIVE),
            id="simple with predictive",
        ),
        # Additional parameters specified for a SimpleScaling policy
        pytest.param(_simple(**SIMPLE, StepAdjustments=STEP), id="simple with steps"),
        # You must specify an AdjustmentType for policy type: SimpleScaling
        pytest.param({"TargetTrackingConfiguration": TRACKING}, id="no type, tracking only"),
        # Additional parameters specified for a SimpleScaling policy
        pytest.param(_simple(**SIMPLE, EstimatedInstanceWarmup=60), id="simple with warmup"),
        pytest.param(
            _simple(**SIMPLE, MetricAggregationType="Average"), id="simple with aggregation"
        ),
        # You must specify an AdjustmentType for policy type: StepScaling
        pytest.param(
            {"PolicyType": "StepScaling", "StepAdjustments": STEP},
            id="step without adjustment type",
        ),
        # You should specify at least one StepAdjustment with a StepScaling policy.
        pytest.param(
            {"PolicyType": "StepScaling", "AdjustmentType": "ChangeInCapacity"},
            id="step without steps",
        ),
        pytest.param(_step(StepAdjustments=[]), id="step with empty steps"),
        # TargetTrackingConfiguration is not supported for a StepScaling policy
        pytest.param(_step(TargetTrackingConfiguration=TRACKING), id="step with tracking"),
        # You can't specify PredictiveScalingConfiguration for policy type: StepScaling
        pytest.param(_step(PredictiveScalingConfiguration=PREDICTIVE), id="step with predictive"),
        # Additional parameters specified for a StepScaling policy
        pytest.param(_step(ScalingAdjustment=1), id="step with adjustment"),
        # You should provide a TargetTrackingConfiguration
        pytest.param({"PolicyType": "TargetTrackingScaling"}, id="tracking without configuration"),
        # StepAdjustments are not supported for a TargetTracking policy
        pytest.param(_tracking(StepAdjustments=STEP), id="tracking with steps"),
        # ScalingAdjustment is not supported for a TargetTracking policy
        pytest.param(_tracking(ScalingAdjustment=1), id="tracking with ScalingAdjustment"),
        # MinAdjustmentMagnitude is not supported for a TargetTracking policy
        pytest.param(
            _tracking(MinAdjustmentMagnitude=1), id="tracking with MinAdjustmentMagnitude"
        ),
        # MetricAggregationType is not supported for a TargetTracking policy
        pytest.param(
            _tracking(MetricAggregationType="Average"), id="tracking with MetricAggregationType"
        ),
        # You can't specify PredictiveScalingConfiguration for policy type: TargetTrackingScaling
        pytest.param(
            _tracking(PredictiveScalingConfiguration=PREDICTIVE),
            id="tracking with PredictiveScalingConfiguration",
        ),
        # You must specify PredictiveScalingConfiguration.
        pytest.param({"PolicyType": "PredictiveScaling"}, id="predictive without configuration"),
        # You can't specify TargetTrackingConfiguration for policy type: PredictiveScaling
        pytest.param(
            {**_predictive(), "TargetTrackingConfiguration": TRACKING},
            id="predictive with tracking",
        ),
        # You can't specify ScalingAdjustment for policy type: PredictiveScaling
        pytest.param(
            {**_predictive(), "ScalingAdjustment": 1}, id="predictive with ScalingAdjustment"
        ),
        # You can't specify AdjustmentType for policy type: PredictiveScaling
        pytest.param(
            {**_predictive(), "AdjustmentType": "ChangeInCapacity"},
            id="predictive with AdjustmentType",
        ),
        # You can't specify MinAdjustmentMagnitude for policy type: PredictiveScaling
        pytest.param(
            {**_predictive(), "MinAdjustmentMagnitude": 1},
            id="predictive with MinAdjustmentMagnitude",
        ),
        # You can't specify MetricAggregationType for policy type: PredictiveScaling
        pytest.param(
            {**_predictive(), "MetricAggregationType": "Average"},
            id="predictive with MetricAggregationType",
        ),
        # You can't specify EstimatedInstanceWarmup for policy type: PredictiveScaling
        pytest.param(
            {**_predictive(), "EstimatedInstanceWarmup": 60},
            id="predictive with EstimatedInstanceWarmup",
        ),
        # You can't specify StepAdjustments for policy type: PredictiveScaling
        pytest.param(
            {**_predictive(), "StepAdjustments": STEP}, id="predictive with StepAdjustments"
        ),
        # Value '-1' at 'cooldown' failed to satisfy constraint: Member must have value greater
        # than or equal to 0
        pytest.param(_simple(Cooldown="-1"), id="negative cooldown"),
        # Value '-1' at 'instanceWarmup' failed to satisfy constraint: Member must have value
        # greater than or equal to 0
        pytest.param(_step(EstimatedInstanceWarmup=-1), id="negative warmup"),
        # If specified, MinAdjustmentMagnitude must be greater than zero.
        pytest.param(
            {
                "AdjustmentType": "PercentChangeInCapacity",
                "ScalingAdjustment": 1,
                "MinAdjustmentMagnitude": 0,
            },
            id="magnitude 0",
        ),
        # MinAdjustmentMagnitude is not supported by the specified adjustment type.
        pytest.param(_simple(MinAdjustmentMagnitude=1), id="magnitude with change"),
        pytest.param(
            _simple(AdjustmentType="ExactCapacity", MinAdjustmentMagnitude=1),
            id="magnitude with exact",
        ),
        # The lower range for adjustment is 0 with the specified adjustment type.
        pytest.param(
            {"AdjustmentType": "ExactCapacity", "ScalingAdjustment": -1}, id="exact capacity -1"
        ),
        # The lowest value for ScalingAdjustment parameter is 0 with the specified adjustment type.
        pytest.param(
            _step(
                AdjustmentType="ExactCapacity",
                StepAdjustments=[{"MetricIntervalLowerBound": 0, "ScalingAdjustment": -1}],
            ),
            id="exact capacity -1 in a step",
        ),
        # Both lower and upper bounds of a StepAdjustment cannot be left unspecified.
        pytest.param(_step(StepAdjustments=[{"ScalingAdjustment": 1}]), id="step without bounds"),
        # You should provide either a CustomizedMetricSpecification or a
        # PredefinedMetricSpecification
        pytest.param(_tracking({}), id="no metric"),
        pytest.param(
            _tracking(
                {"PredefinedMetricSpecification": CPU, "CustomizedMetricSpecification": CUSTOM}
            ),
            id="two metrics",
        ),
        pytest.param(
            _tracking(
                {
                    "PredefinedMetricSpecification": CPU,
                    "CustomizedMetricSpecification": {"Metrics": [QUERY]},
                }
            ),
            id="predefined metric and metrics",
        ),
        # Target value must be between 8.51592E-12 and 1.174271E17
        pytest.param(
            _tracking({"PredefinedMetricSpecification": CPU, "TargetValue": 0}), id="target value 0"
        ),
        # Target value must be greater than 0.0.
        pytest.param(_predictive(target=0), id="predictive target value 0"),
        # Resource label should be specified for predefined metric type ALBRequestCountPerTarget
        pytest.param(
            _tracking(
                {
                    "PredefinedMetricSpecification": {
                        "PredefinedMetricType": "ALBRequestCountPerTarget"
                    }
                }
            ),
            id="ALB metric without label",
        ),
        # Resource label should not be specified for predefined metric type
        # ASGAverageCPUUtilization
        pytest.param(
            _tracking({"PredefinedMetricSpecification": {**CPU, "ResourceLabel": LABEL}}),
            id="CPU metric with label",
        ),
        # Resource label should not be specified for predefined metric type ASGAverageNetworkIn
        pytest.param(
            _tracking(
                {
                    "PredefinedMetricSpecification": {
                        "PredefinedMetricType": "ASGAverageNetworkIn",
                        "ResourceLabel": LABEL,
                    }
                }
            ),
            id="network metric with label",
        ),
        # A customized metric specification with 'Metrics' specified cannot have any of
        # ['Dimensions', 'MetricName', 'Namespace', 'Statistic', 'Unit', 'Period'] specified as
        # well.
        pytest.param(_customized(Metrics=[QUERY], MetricName="m"), id="metrics with MetricName"),
        pytest.param(
            _customized(Metrics=[QUERY], Dimensions=[{"Name": "a", "Value": "b"}]),
            id="metrics with Dimensions",
        ),
        pytest.param(_customized(Metrics=[QUERY], Namespace="n"), id="metrics with Namespace"),
        pytest.param(_customized(Metrics=[QUERY], Statistic="Sum"), id="metrics with Statistic"),
        pytest.param(_customized(Metrics=[QUERY], Unit="Percent"), id="metrics with Unit"),
        pytest.param(_customized(Metrics=[QUERY], Period=60), id="metrics with Period"),
        # 1 validation error detected: Value null at
        # 'targetTrackingConfiguration.customizedMetricSpecification.metricName' failed to satisfy
        # constraint: Member must not be null
        pytest.param(_customized(Namespace="n", Statistic="Sum"), id="customized without name"),
        # Value null at 'targetTrackingConfiguration.customizedMetricSpecification.namespace'
        # failed to satisfy constraint: Member must not be null
        pytest.param(
            _customized(MetricName="m", Statistic="Sum"), id="customized without namespace"
        ),
        # Value null at 'targetTrackingConfiguration.customizedMetricSpecification.statistic'
        # failed to satisfy constraint: Member must not be null
        pytest.param(_customized(MetricName="m", Namespace="n"), id="customized without statistic"),
        # A metric period greater than 60 isn't supported. Specify a 'period' value less than or
        # equal to 60 and try again.
        pytest.param(_customized(**CUSTOM, Period=120), id="period 120"),
        pytest.param(_customized(Metrics=[{**QUERY, "Period": 120}]), id="query period 120"),
        pytest.param(
            _customized(Metrics=[{"Id": "m1", "MetricStat": {**STAT, "Period": 120}}]),
            id="metric stat period 120",
        ),
        # Unable to create alarms in CloudWatch: The parameters MetricDataQuery Expression and
        # MetricStat are mutually exclusive and you have specified both.
        pytest.param(
            _customized(Metrics=[{**QUERY, "Expression": "m1"}]), id="expression and metric stat"
        ),
        # The metric specification is invalid. A policy must have either one scaling metric and one
        # load metric or one metric pair.
        pytest.param(_predictive({**PAIR, **SCALING}), id="metrics pair-scalingp"),
        pytest.param(_predictive({**PAIR, **CUSTOM_SCALING}), id="metrics pair-scalingc"),
        pytest.param(_predictive({**PAIR, **LOAD}), id="metrics pair-loadp"),
        pytest.param(_predictive({**PAIR, **CUSTOM_LOAD}), id="metrics pair-loadc"),
        # The metric specification is invalid. Capacity metric can only be used when you use
        # customized load metric.
        pytest.param(_predictive({**PAIR, **CAPACITY}), id="metrics pair-capacity"),
        # The metric specification is invalid. A policy must have either one scaling metric and one
        # load metric or one metric pair.
        pytest.param(_predictive(SCALING), id="metrics scaling-only"),
        pytest.param(_predictive(LOAD), id="metrics load-only"),
        pytest.param(_predictive({}), id="metrics empty"),
        pytest.param(_predictive({**SCALING, **CUSTOM_SCALING, **LOAD}), id="metrics two-scaling"),
        pytest.param(_predictive({**SCALING, **LOAD, **CUSTOM_LOAD}), id="metrics two-load"),
        # The metric specification is invalid. Capacity metric can only be used when you use
        # customized load metric.
        pytest.param(_predictive({**SCALING, **LOAD, **CAPACITY}), id="metrics capacity-loadp"),
        # You must not specify max capacity buffer when using HonorMaxCapacity.
        pytest.param(_predictive(MaxCapacityBuffer=10), id="buffer without behavior"),
        pytest.param(
            _predictive(MaxCapacityBreachBehavior="HonorMaxCapacity", MaxCapacityBuffer=10),
            id="buffer with honor",
        ),
        # You must specify max capacity buffer when using IncreaseMaxCapacity.
        pytest.param(
            _predictive(MaxCapacityBreachBehavior="IncreaseMaxCapacity"),
            id="increase without buffer",
        ),
        # A resource label is required. A resource label identifies the Application Load Balancer
        # target group for the Application Load Balancer metric that's specified.
        pytest.param(
            _predictive(
                {"PredefinedMetricPairSpecification": {"PredefinedMetricType": "ALBRequestCount"}}
            ),
            id="ALB pair without label",
        ),
        pytest.param(
            _predictive(
                {
                    "PredefinedScalingMetricSpecification": {
                        "PredefinedMetricType": "ALBRequestCountPerTarget"
                    },
                    **LOAD,
                }
            ),
            id="ALB scaling metric without label",
        ),
        pytest.param(
            _predictive(
                {
                    **SCALING,
                    "PredefinedLoadMetricSpecification": {
                        "PredefinedMetricType": "ALBTargetGroupRequestCount"
                    },
                }
            ),
            id="ALB load metric without label",
        ),
    ],
)
def test_scaling_policy_invalid(policy_validator, policy):
    assert list(policy_validator.iter_errors(policy))


def test_metrics_exclusion_reports_once(policy_validator):
    # The three flat properties are not asked for when Metrics is there.
    policy = _customized(Metrics=[QUERY], MetricName="m")
    messages = [e.message for e in policy_validator.iter_errors(policy)]
    assert not any("required property" in m for m in messages)
