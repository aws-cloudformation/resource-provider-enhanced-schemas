"""Manual patch constraints on AWS::RDS::DBCluster."""

from __future__ import annotations

import json

import pytest

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import RegexValidator, _load_manual

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "definitions": {
        "ServerlessV2ScalingConfiguration": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "MaxCapacity": {"type": "number"},
                "MinCapacity": {"type": "number"},
                "SecondsUntilAutoPause": {"type": "integer"},
            },
        }
    },
    "properties": {
        "AvailabilityZones": {"type": "array", "items": {"type": "string"}},
        "BacktrackWindow": {"type": "integer", "minimum": 0},
        "DatabaseInsightsMode": {"type": "string"},
        "EnableGlobalWriteForwarding": {"type": "boolean"},
        "Engine": {"type": "string"},
        "GlobalClusterIdentifier": {"type": "string"},
        "MasterUserPassword": {"type": "string"},
        "MasterUsername": {"type": "string"},
        "MonitoringInterval": {"type": "integer"},
        "PerformanceInsightsEnabled": {"type": "boolean"},
        "PerformanceInsightsRetentionPeriod": {"type": "integer"},
        "Port": {"type": "integer"},
        "ServerlessV2ScalingConfiguration": {
            "$ref": "#/definitions/ServerlessV2ScalingConfiguration"
        },
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual("aws_rds_dbcluster"))
    return RegexValidator(translate_custom_keywords(patched))


def _cluster(**props):
    return {"Engine": "aurora-postgresql", "MasterUsername": "dbadmin", **props}


def _sv2(**config):
    return {"ServerlessV2ScalingConfiguration": config}


@pytest.mark.parametrize(
    "props",
    [
        {},
        {"Port": 1150},
        {"Port": 65535},
        {"AvailabilityZones": ["us-east-1a", "us-east-1b", "us-east-1c"]},
        {"Engine": "aurora-mysql", "BacktrackWindow": 259200},
        {"BacktrackWindow": 0},
        {"MonitoringInterval": 60},
        {"MasterUserPassword": ""},
        {"MasterUserPassword": "a" * 99},
        {"Engine": "aurora-mysql", "MasterUserPassword": "a" * 41},
        {"Engine": "mysql", "MasterUserPassword": "a" * 99},
        _sv2(MinCapacity=0.5, MaxCapacity=256),
        _sv2(MinCapacity=0, MaxCapacity=384, SecondsUntilAutoPause=300),
        # The ceiling depends on the engine version, so it is a cfn-lint warning (#5284)
        _sv2(MinCapacity=0.5, MaxCapacity=385),
        _sv2(MinCapacity=1, MaxCapacity=1),
        _sv2(MinCapacity=1.5, MaxCapacity=40.5),
        _sv2(MaxCapacity=4, SecondsUntilAutoPause=300),
        {"EnableGlobalWriteForwarding": True, "GlobalClusterIdentifier": "global"},
        {"EnableGlobalWriteForwarding": False},
        {
            "DatabaseInsightsMode": "advanced",
            "PerformanceInsightsEnabled": True,
            "PerformanceInsightsRetentionPeriod": 31,
        },
        {"DatabaseInsightsMode": "standard"},
    ],
)
def test_accepts(validator, props):
    assert list(validator.iter_errors(_cluster(**props))) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid endpoint port 65536. Valid range is: 1150-65535
        {"Port": 1149},
        {"Port": 65536},
        # You cannot specify more than 3 availability zones.
        {"AvailabilityZones": ["us-east-1a", "us-east-1b", "us-east-1c", "us-east-1d"]},
        # The specified value (259201) is not a valid Backtrack Window. ... 0 to 259200
        {"Engine": "aurora-mysql", "BacktrackWindow": 259201},
        # Backtrack is not enabled for the aurora-postgresql engine.
        {"BacktrackWindow": 3600},
        # Invalid monitoring interval, please enter a value in [0, 1, 5, 10, 15, 30, 60]
        {"MonitoringInterval": 45},
        # ... not a valid password because it is shorter than 8 characters.
        {"MasterUserPassword": "abcdefg"},
        # ... not a valid password because it is longer than 99 characters.
        {"MasterUserPassword": "a" * 100},
        # ... not a valid password because it is longer than 41 characters.
        {"Engine": "aurora-mysql", "MasterUserPassword": "a" * 42},
        # Serverless v2 capacity value 0.3 is not valid. It must be a multiple of 0.5.
        _sv2(MinCapacity=0.3, MaxCapacity=4),
        _sv2(MinCapacity=0.5, MaxCapacity=4.3),
        # Serverless v2 maximum capacity 0.5 isn't valid. The maximum capacity must be at least 1.0.
        _sv2(MinCapacity=0.5, MaxCapacity=0.5),
        # SecondsUntilAutoPause can only be specified when minimum capacity is 0.
        _sv2(MinCapacity=1, MaxCapacity=4, SecondsUntilAutoPause=600),
        # Requested global functionality, but global cluster identifier is not specified
        {"EnableGlobalWriteForwarding": True},
        {"EnableGlobalWriteForwarding": True, "GlobalClusterIdentifier": ""},
        # You can't enable the Advanced mode of Database Insights until you set the retention
        # period for Performance Insights to at least 31 days.
        {
            "DatabaseInsightsMode": "advanced",
            "PerformanceInsightsEnabled": True,
            "PerformanceInsightsRetentionPeriod": 30,
        },
        {"DatabaseInsightsMode": "advanced", "PerformanceInsightsRetentionPeriod": 31},
        {"DatabaseInsightsMode": "advanced", "PerformanceInsightsEnabled": True},
    ],
)
def test_rejects(validator, props):
    assert list(validator.iter_errors(_cluster(**props))) != []
