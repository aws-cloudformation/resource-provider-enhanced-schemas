"""Manual patch constraints on AWS::SNS::Topic and AWS::SNS::TopicPolicy."""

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


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


# ------------------------------------------------------------------- Topic

TOPIC = {
    **_obj(
        ContentBasedDeduplication={"type": ["boolean", "string"]},
        DeliveryStatusLogging=_list({"$ref": "#/definitions/LoggingConfig"}),
        DisplayName=_STR,
        FifoThroughputScope=_STR,
        FifoTopic={"type": ["boolean", "string"]},
        TopicName=_STR,
        TracingConfig=_STR,
    ),
    "definitions": {
        "LoggingConfig": _obj(SuccessFeedbackSampleRate=_STR),
    },
}


def _rate(value):
    return {"DeliveryStatusLogging": [{"SuccessFeedbackSampleRate": value}]}


@pytest.fixture(scope="module")
def topic():
    return _validator(TOPIC, "aws_sns_topic")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({}, id="empty"),
        pytest.param({"TopicName": ""}, id="empty name"),
        pytest.param({"TopicName": "a" * 256}, id="256 character name"),
        pytest.param({"TopicName": "a" * 251 + ".fifo", "FifoTopic": True}, id="fifo name"),
        pytest.param({"TopicName": "a.fifo", "FifoTopic": "true"}, id="FifoTopic as a string"),
        pytest.param({"FifoTopic": True}, id="fifo topic without a name"),
        pytest.param({"FifoTopic": True, "TopicName": ""}, id="fifo topic with an empty name"),
        pytest.param({"TopicName": "a", "FifoTopic": False}, id="standard topic"),
        pytest.param(
            {
                "FifoTopic": True,
                "ContentBasedDeduplication": True,
                "FifoThroughputScope": "MessageGroup",
            },
            id="fifo attributes",
        ),
        pytest.param({"FifoTopic": True, "FifoThroughputScope": "Topic"}, id="topic scope"),
        pytest.param(
            {"FifoTopic": True, "ContentBasedDeduplication": False}, id="deduplication off"
        ),
        pytest.param({"DisplayName": "d" * 100}, id="100 character display name"),
        pytest.param({"TracingConfig": "PassThrough"}, id="defaults"),
        pytest.param({"TracingConfig": "Active"}, id="tracing"),
        pytest.param(_rate("0"), id="sample rate 0"),
        pytest.param(_rate("100"), id="sample rate 100"),
        pytest.param(_rate("005"), id="sample rate with leading zeros"),
        pytest.param(_rate("+5"), id="sample rate with a plus sign"),
        pytest.param(_rate("-0"), id="sample rate -0"),
    ],
)
def test_topic_valid(topic, props):
    assert _errors(topic, props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid parameter: Topic Name
        pytest.param({"TopicName": "my topic"}, id="name characters"),
        pytest.param({"TopicName": "a", "FifoTopic": True}, id="fifo topic without the suffix"),
        pytest.param({"TopicName": "a.fifo"}, id="fifo name without FifoTopic"),
        pytest.param({"TopicName": "a.fifo", "FifoTopic": False}, id="fifo name, standard topic"),
        # Unknown attribute ContentBasedDeduplication
        pytest.param({"ContentBasedDeduplication": True}, id="deduplication on a standard topic"),
        pytest.param(
            {"ContentBasedDeduplication": False}, id="deduplication off on a standard topic"
        ),
        # Unknown attribute FifoThroughputScope
        pytest.param({"FifoThroughputScope": "Topic"}, id="throughput scope on a standard topic"),
        # Invalid FifoThroughputScope: topic
        pytest.param({"FifoTopic": True, "FifoThroughputScope": "topic"}, id="unknown scope"),
        # Invalid parameter: Attributes Reason: DisplayName
        pytest.param({"DisplayName": "d" * 101}, id="101 character display name"),
        # Invalid tracing config value: On
        pytest.param({"TracingConfig": "On"}, id="unknown tracing config"),
        pytest.param({"TracingConfig": "active"}, id="lower case tracing config"),
        # 101 value provided is not an integer between 0-100
        pytest.param(_rate("101"), id="sample rate 101"),
        pytest.param(_rate(""), id="empty sample rate"),
        pytest.param(_rate("-1"), id="negative sample rate"),
        pytest.param(_rate("50.5"), id="fractional sample rate"),
    ],
)
def test_topic_invalid(topic, props):
    assert _errors(topic, props)


# ------------------------------------------------------------- TopicPolicy


@pytest.fixture(scope="module")
def topic_policy():
    return _validator(_obj(Topics=_list(_STR)), "aws_sns_topicpolicy")


@pytest.mark.parametrize(
    "topic_ref, valid",
    [
        pytest.param("arn:aws:sns:us-east-1:123456789012:t", True, id="ARN"),
        # Invalid parameter: TopicArn Reason: An ARN must have at least 6 elements, not 1
        pytest.param("my-topic", False, id="name"),
    ],
)
def test_topic_policy(topic_policy, topic_ref, valid):
    assert (_errors(topic_policy, {"Topics": [topic_ref]}) == []) is valid
