"""Manual patch constraints on AWS::Events::ApiDestination, Archive, Connection, Endpoint
and EventBus."""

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


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


ACCOUNT = "us-east-1:123456789012"

BASES = {
    "apidestination": _obj(InvocationEndpoint=_STR),
    "archive": _obj(SourceArn=_STR),
    "connection": _obj(AuthorizationType=_STR, AuthParameters={"type": "object"}),
    "endpoint": _obj(ReplicationConfig=_obj(State=_STR), RoleArn=_STR),
    "eventbus": _obj(DeadLetterConfig=_obj(Arn=_STR), Name=_STR),
}


@pytest.fixture(scope="module")
def check():
    built = {name: _validator(base, f"aws_events_{name}") for name, base in BASES.items()}
    return lambda name, props: _errors(built[name], props)


API_KEY = {"ApiKeyAuthParameters": {"ApiKeyName": "k", "ApiKeyValue": "v"}}
BASIC = {"BasicAuthParameters": {"Username": "u", "Password": "p"}}
OAUTH = {"OAuthParameters": {"AuthorizationEndpoint": "https://example.com/token"}}
ROLE = "arn:aws:iam::123456789012:role/r"


def _bus_dlq(arn):
    return {"Name": "bus", "DeadLetterConfig": {"Arn": arn}}


@pytest.mark.parametrize(
    "resource, props",
    [
        ("apidestination", {"InvocationEndpoint": "https://example.com/x/*"}),
        ("apidestination", {"InvocationEndpoint": "HTTPS://example.com/x"}),
        ("apidestination", {"InvocationEndpoint": "example.com/x"}),
        ("apidestination", {"InvocationEndpoint": "example.com:8443/x"}),
        ("archive", {"SourceArn": f"arn:aws:events:{ACCOUNT}:event-bus/default"}),
        ("connection", {"AuthorizationType": "API_KEY", "AuthParameters": API_KEY}),
        ("connection", {"AuthorizationType": "BASIC", "AuthParameters": BASIC}),
        ("connection", {"AuthorizationType": "OAUTH_CLIENT_CREDENTIALS", "AuthParameters": OAUTH}),
        ("endpoint", {"ReplicationConfig": {"State": "DISABLED"}}),
        ("endpoint", {"ReplicationConfig": {"State": "ENABLED"}, "RoleArn": ROLE}),
        ("endpoint", {"RoleArn": ROLE}),
        ("eventbus", _bus_dlq(f"arn:aws:sqs:{ACCOUNT}:q")),
        ("eventbus", {"Name": "bus", "DeadLetterConfig": {}}),
        ("eventbus", {"Name": "aws.partner/example.com/acct/source"}),
    ],
)
def test_valid(check, resource, props):
    assert check(resource, props) == []


@pytest.mark.parametrize(
    "resource, props",
    [
        # Parameter InvocationEndpoint is not valid. Reason: Endpoint 'http://example.com/x' is
        # not valid
        ("apidestination", {"InvocationEndpoint": "http://example.com/x"}),
        ("apidestination", {"InvocationEndpoint": "HTTP://example.com/x"}),
        ("apidestination", {"InvocationEndpoint": "ftp://example.com/x"}),
        ("apidestination", {"InvocationEndpoint": "wss://example.com/x"}),
        # Value 'arn:aws:sqs:...' at 'eventSourceArn' failed to satisfy constraint
        ("archive", {"SourceArn": f"arn:aws:sqs:{ACCOUNT}:q"}),
        # Parameter EventSourceArn is not valid. Reason: Must contain an event bus ARN.
        ("archive", {"SourceArn": f"arn:aws:events:{ACCOUNT}:rule/x"}),
        # BasicAuthParameters not provided for BASIC AuthorizationType.
        ("connection", {"AuthorizationType": "BASIC", "AuthParameters": API_KEY}),
        ("connection", {"AuthorizationType": "API_KEY", "AuthParameters": BASIC}),
        (
            "connection",
            {"AuthorizationType": "OAUTH_CLIENT_CREDENTIALS", "AuthParameters": API_KEY},
        ),
        # When replication is enabled, role cannot be empty.
        ("endpoint", {"ReplicationConfig": {"State": "ENABLED"}}),
        ("endpoint", {}),
        # sns is not supported as a dead letter resource.
        ("eventbus", _bus_dlq(f"arn:aws:sns:{ACCOUNT}:t")),
        ("eventbus", _bus_dlq(f"arn:aws:lambda:{ACCOUNT}:function:f")),
        # Event bus name must not contain '/'.
        ("eventbus", {"Name": "team/bus"}),
    ],
)
def test_invalid(check, resource, props):
    assert check(resource, props)
