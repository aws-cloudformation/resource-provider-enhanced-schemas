"""Manual patch constraints on AWS::ApiGatewayV2::Route."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_STRS = {"type": "array", "items": _STR}


def _obj(**props):
    return {"type": "object", "properties": props}


SCHEMAS = {
    "route": _obj(
        AuthorizationScopes=_STRS,
        AuthorizationType=_STR,
        AuthorizerId=_STR,
        Target=_STR,
    ),
}


def _errors(resource, instance):
    base = json.loads(json.dumps(SCHEMAS[resource]))
    patched = apply_patches(base, _load_manual(f"aws_apigatewayv2_{resource}"))
    return list(Validator(translate_custom_keywords(patched)).iter_errors(instance))


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        ("route", {"AuthorizationType": "JWT", "AuthorizerId": "a", "AuthorizationScopes": ["s"]}),
        ("route", {"AuthorizationType": "CUSTOM", "AuthorizerId": "a", "AuthorizationScopes": []}),
        ("route", {"AuthorizationScopes": []}),
        ("route", {"AuthorizationType": "AWS_IAM", "Target": "integrations/abc"}),
        ("route", {"AuthorizationType": "JWT", "AuthorizerId": "a"}),
        ("route", {"AuthorizationType": "NONE", "AuthorizationScopes": []}),
        ("route", {"Target": ""}),
        ("route", {"Target": " "}),
    ],
)
def test_valid(resource, instance):
    assert _errors(resource, instance) == []


@pytest.mark.parametrize(
    ("resource", "instance"),
    [
        # Invalid authorizer ID specified. Setting the authorization type to JWT requires a
        # valid JWT authorizer.
        ("route", {"AuthorizationType": "JWT"}),
        # Invalid authorizer ID specified. Setting the authorization type to CUSTOM or
        # COGNITO_USER_POOLS requires a valid authorizer.
        ("route", {"AuthorizationType": "CUSTOM"}),
        # Invalid Route authorization type specified. Authorization Scopes are only valid for
        # COGNITO_USER_POOLS and JWT authorization types
        ("route", {"AuthorizationScopes": ["s"]}),
        ("route", {"AuthorizationType": "NONE", "AuthorizationScopes": ["s"]}),
        ("route", {"AuthorizationType": "AWS_IAM", "AuthorizationScopes": ["s"]}),
        (
            "route",
            {"AuthorizationType": "CUSTOM", "AuthorizerId": "a", "AuthorizationScopes": ["s"]},
        ),
        # Unexpected or malformed target in route null. Correct format should be
        # integrations/<integration_id>.
        ("route", {"Target": "notintegrations/abc"}),
        ("route", {"Target": "abc"}),
        ("route", {"Target": "/integrations/abc"}),
        ("route", {"Target": "Integrations/abc"}),
    ],
)
def test_invalid(resource, instance):
    assert _errors(resource, instance)
