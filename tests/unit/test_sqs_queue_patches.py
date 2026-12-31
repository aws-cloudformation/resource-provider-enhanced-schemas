"""Manual patch constraints on AWS::SQS::Queue and AWS::SQS::QueuePolicy."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_JSON = {"type": ["object", "string"]}


def _obj(**props):
    return {"type": "object", "properties": props}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


# ------------------------------------------------------------------- Queue

QUEUE = _obj(
    DeduplicationScope=_STR,
    FifoQueue={"type": ["boolean", "string"]},
    FifoThroughputLimit=_STR,
    KmsMasterKeyId=_STR,
    QueueName=_STR,
    RedriveAllowPolicy=_JSON,
    RedrivePolicy={
        "type": ["object", "string"],
        "properties": {"deadLetterTargetArn": _STR, "maxReceiveCount": _INT},
    },
    SqsManagedSseEnabled={"type": ["boolean", "string"]},
)

DLQ = "arn:aws:sqs:us-east-1:123456789012:dlq"


def _redrive(count=5, arn=DLQ):
    return {"RedrivePolicy": {"deadLetterTargetArn": arn, "maxReceiveCount": count}}


def _allow(permission, sources=None):
    policy = {"redrivePermission": permission}
    if sources is not None:
        policy["sourceQueueArns"] = [
            f"arn:aws:sqs:us-east-1:123456789012:s{i}" for i in range(sources)
        ]
    return {"RedriveAllowPolicy": policy}


@pytest.fixture(scope="module")
def queue():
    return _validator(QUEUE, "aws_sqs_queue")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({}, id="empty"),
        pytest.param({"QueueName": ""}, id="empty name"),
        pytest.param({"QueueName": "a" * 80}, id="80 character name"),
        pytest.param({"QueueName": "my-queue_1"}, id="name characters"),
        pytest.param(
            {"QueueName": "a" * 75 + ".fifo", "FifoQueue": True}, id="80 character fifo name"
        ),
        pytest.param({"QueueName": "a.fifo", "FifoQueue": "true"}, id="FifoQueue as a string"),
        pytest.param({"QueueName": "a", "FifoQueue": False}, id="standard queue"),
        pytest.param(
            {"DeduplicationScope": "messageGroup", "FifoThroughputLimit": "perMessageGroupId"},
            id="high throughput",
        ),
        pytest.param(
            {"DeduplicationScope": "queue", "FifoThroughputLimit": "perQueue"}, id="per queue"
        ),
        pytest.param({"SqsManagedSseEnabled": True}, id="SQS SSE"),
        pytest.param({"KmsMasterKeyId": "alias/aws/sqs"}, id="KMS SSE"),
        pytest.param(
            {"KmsMasterKeyId": "alias/aws/sqs", "SqsManagedSseEnabled": False},
            id="KMS SSE with SQS SSE off",
        ),
        pytest.param({"KmsMasterKeyId": "", "SqsManagedSseEnabled": True}, id="empty KMS key"),
        pytest.param(_redrive(1), id="one receive"),
        pytest.param(_redrive(1000), id="1000 receives"),
        pytest.param(_redrive(arn=DLQ.replace("aws", "aws-us-gov", 1)), id="GovCloud queue"),
        pytest.param({"RedrivePolicy": json.dumps(_redrive()["RedrivePolicy"])}, id="JSON string"),
        pytest.param(_allow("allowAll"), id="allow all"),
        pytest.param(_allow("denyAll"), id="deny all"),
        pytest.param(_allow("byQueue", 1), id="one source queue"),
        pytest.param(_allow("byQueue", 10), id="ten source queues"),
    ],
)
def test_queue_valid(queue, props):
    assert _errors(queue, props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length
        pytest.param({"QueueName": "a" * 81}, id="81 character name"),
        pytest.param(
            {"QueueName": "a" * 76 + ".fifo", "FifoQueue": True}, id="81 character fifo name"
        ),
        pytest.param({"QueueName": "my queue"}, id="name characters"),
        pytest.param({"QueueName": "a.fifo"}, id="fifo name without FifoQueue"),
        pytest.param(
            {"QueueName": "a.fifo", "FifoQueue": False}, id="fifo name on a standard queue"
        ),
        # To set FifoThroughputLimit to perMessageGroupId, the DeduplicationScope must be
        # messageGroup.
        pytest.param({"FifoThroughputLimit": "perMessageGroupId"}, id="no DeduplicationScope"),
        pytest.param(
            {"DeduplicationScope": "queue", "FifoThroughputLimit": "perMessageGroupId"},
            id="queue DeduplicationScope",
        ),
        # You can use one type of server-side encryption (SSE) at one time. You can either enable
        # KMS SSE or SQS SSE.
        pytest.param(
            {"KmsMasterKeyId": "alias/aws/sqs", "SqsManagedSseEnabled": True}, id="both SSE types"
        ),
        # Redrive policy does not contain mandatory attribute: maxReceiveCount.
        pytest.param({"RedrivePolicy": {"deadLetterTargetArn": DLQ}}, id="no maxReceiveCount"),
        # Redrive policy does not contain mandatory attribute: deadLetterTargetArn.
        pytest.param({"RedrivePolicy": {"maxReceiveCount": 5}}, id="no deadLetterTargetArn"),
        # Invalid value for maxReceiveCount.
        pytest.param(_redrive(0), id="zero receives"),
        pytest.param(_redrive(1001), id="1001 receives"),
        # Only SQS queues are valid resources for deadLetterTargetArn.
        pytest.param(_redrive(arn=DLQ.replace("sqs", "sns")), id="topic as dead-letter queue"),
        # Amazon SQS can't create the redrive allow policy, as it's in an unsupported format.
        pytest.param({"RedriveAllowPolicy": {"sourceQueueArns": [DLQ]}}, id="no redrivePermission"),
        pytest.param(_allow("allowSome"), id="unknown redrivePermission"),
        # When you specify the byQueue permission type, you must also specify one or more
        # sourceQueueArns values.
        pytest.param(_allow("byQueue"), id="byQueue without sources"),
        pytest.param(_allow("byQueue", 0), id="byQueue with an empty source list"),
        # To specify one or more source queue ARNs, you must set redrivePermission to byQueue.
        pytest.param(_allow("allowAll", 1), id="allowAll with sources"),
        pytest.param(_allow("denyAll", 1), id="denyAll with sources"),
    ],
)
def test_queue_invalid(queue, props):
    assert _errors(queue, props)


# ------------------------------------------------------------- QueuePolicy


@pytest.fixture(scope="module")
def queue_policy():
    return _validator(_obj(Queues=_list(_STR)), "aws_sqs_queuepolicy")


@pytest.mark.parametrize(
    "queues, valid",
    [
        pytest.param(["https://sqs.us-east-1.amazonaws.com/123456789012/q"], True, id="URL"),
        # The address arn:aws:sqs:... is not valid for this endpoint.
        pytest.param([DLQ], False, id="ARN"),
        # Queues are required
        pytest.param([], False, id="empty"),
    ],
)
def test_queue_policy(queue_policy, queues, valid):
    assert (_errors(queue_policy, {"Queues": queues}) == []) is valid
