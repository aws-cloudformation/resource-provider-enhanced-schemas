"""Manual patch constraints on AWS::SNS::Subscription."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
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


SQS_ARN = "arn:aws:sqs:us-east-1:123456789012:q"

SUBSCRIPTION = _obj(
    DeliveryPolicy=_JSON,
    Endpoint=_STR,
    FilterPolicy=_JSON,
    FilterPolicyScope=_STR,
    Protocol=_STR,
    RedrivePolicy=_JSON,
)


def _sub(protocol="sqs", endpoint=SQS_ARN, **props):
    return {"Protocol": protocol, "Endpoint": endpoint, **props}


def _retry(**values):
    return _sub("https", "https://example.com/", DeliveryPolicy={"healthyRetryPolicy": values})


def _throttle(value):
    return _sub(
        "https",
        "https://example.com/",
        DeliveryPolicy={"throttlePolicy": {"maxReceivesPerSecond": value}},
    )


@pytest.fixture(scope="module")
def subscription():
    return _validator(SUBSCRIPTION, "aws_sns_subscription")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param(_sub(), id="sqs"),
        pytest.param(_sub(endpoint=SQS_ARN.replace("aws", "aws-cn", 1)), id="sqs in China"),
        pytest.param(_sub(RedrivePolicy={"deadLetterTargetArn": SQS_ARN}), id="redrive"),
        pytest.param(
            _sub(RedrivePolicy=json.dumps({"deadLetterTargetArn": SQS_ARN})), id="redrive string"
        ),
        pytest.param(_sub(FilterPolicy={"a": ["x", 1, True, {"prefix": "y"}]}), id="filter"),
        pytest.param(
            _sub(FilterPolicy={"$or": [{"a": ["1"]}, {"b": ["2"]}]}), id="filter with $or"
        ),
        pytest.param(
            _sub(FilterPolicy={"a": {"b": ["x"]}}, FilterPolicyScope="MessageBody"),
            id="nested filter on the body",
        ),
        pytest.param(
            _sub(FilterPolicy={"a": ["x"]}, FilterPolicyScope="MessageAttributes"),
            id="explicit attribute scope",
        ),
        pytest.param(
            _sub(FilterPolicy={"a": ["x"]}, FilterPolicyScope="messagebody"), id="scope case"
        ),
        pytest.param(
            _retry(
                backoffFunction="linear",
                maxDelayTarget=20,
                minDelayTarget=1,
                numMaxDelayRetries=0,
                numMinDelayRetries=0,
                numNoDelayRetries=0,
                numRetries=100,
            ),
            id="retry boundaries",
        ),
        pytest.param(_retry(maxDelayTarget=3600, numRetries=1), id="longest delay"),
        pytest.param(_retry(numRetries=0), id="no retries"),
        *[
            pytest.param(_retry(backoffFunction=name), id=f"{name} backoff")
            for name in ("arithmetic", "exponential", "geometric", "linear", "Linear")
        ],
        pytest.param(_throttle(1), id="throttle 1"),
    ],
)
def test_subscription_valid(subscription, props):
    assert _errors(subscription, props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid parameter: SQS endpoint ARN
        pytest.param(_sub(endpoint="https://sqs.us-east-1.amazonaws.com/1/q"), id="queue URL"),
        # Invalid parameter: Endpoint
        pytest.param({"Protocol": "sqs"}, id="sqs without an endpoint"),
        # RedrivePolicy: Missing deadLetterTargetArn attribute
        pytest.param(_sub(RedrivePolicy={}), id="redrive without a target"),
        # RedrivePolicy: deadLetterTargetArn must be a SQS queue
        pytest.param(
            _sub(RedrivePolicy={"deadLetterTargetArn": "arn:aws:sns:us-east-1:123456789012:t"}),
            id="topic as dead-letter queue",
        ),
        # FilterPolicy: Empty arrays are not allowed
        pytest.param(_sub(FilterPolicy={"a": []}), id="empty filter array"),
        # FilterPolicy: Match value must be String, number, true, false, or null
        pytest.param(_sub(FilterPolicy={"a": [["1"]]}), id="array inside a filter array"),
        # FilterPolicy: "a" must be an object or an array
        pytest.param(_sub(FilterPolicy={"a": "1"}), id="scalar filter value"),
        # Filter policy scope MessageAttributes does not support nested filter policy
        pytest.param(_sub(FilterPolicy={"a": {"b": ["1"]}}), id="nested filter"),
        pytest.param(
            _sub(FilterPolicy={"a": {"b": ["1"]}}, FilterPolicyScope="MessageAttributes"),
            id="nested filter on attributes",
        ),
        # FilterPolicyScope: Invalid value [MessageHeaders]. Please use either MessageBody or
        # MessageAttributes
        pytest.param(
            _sub(FilterPolicy={"a": ["1"]}, FilterPolicyScope="MessageHeaders"), id="unknown scope"
        ),
        # the value [quadratic] is not a valid backoff function
        pytest.param(_retry(backoffFunction="quadratic"), id="unknown backoff function"),
        # healthyRetryPolicy.numRetries must be less than or equal to 100
        pytest.param(_retry(numRetries=101), id="101 retries"),
        # healthyRetryPolicy.<name> must be greater than or equal to ...
        pytest.param(_retry(numRetries=-1), id="negative numRetries"),
        pytest.param(_retry(numNoDelayRetries=-1), id="negative numNoDelayRetries"),
        pytest.param(_retry(numMinDelayRetries=-1), id="negative numMinDelayRetries"),
        pytest.param(_retry(numMaxDelayRetries=-1), id="negative numMaxDelayRetries"),
        pytest.param(_retry(minDelayTarget=0), id="minDelayTarget 0"),
        # healthyRetryPolicy.maxDelayTarget must be less than or equal to 3600
        pytest.param(_retry(maxDelayTarget=3601), id="maxDelayTarget 3601"),
        # throttlePolicy.maxReceivesPerSecond must be >= 1
        pytest.param(_throttle(0), id="throttle 0"),
    ],
)
def test_subscription_invalid(subscription, props):
    assert _errors(subscription, props)
