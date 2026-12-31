"""Manual patch constraints on IAM entity names, paths and managed policy references."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_ARNS = {"type": "array", "items": _STR}
_NAMES = {"type": "array", "items": _STR}

BASE = {
    "type": "object",
    "properties": {
        name: _STR
        for name in (
            "AWSServiceName",
            "InstanceProfileName",
            "ManagedPolicyName",
            "Path",
            "PermissionsBoundary",
            "PolicyName",
            "RoleName",
            "UserName",
        )
    }
    | {
        "Groups": _NAMES,
        "ManagedPolicyArns": _ARNS,
        "Policies": {"type": "array", "items": {"$ref": "#/definitions/Policy"}},
        "PolicyDocument": {"type": ["object", "string"]},
        "Roles": _NAMES,
    },
    "definitions": {"Policy": {"type": "object", "properties": {"PolicyName": _STR}}},
}

_PATH_TYPES = ["role", "user", "group", "instanceprofile"]
_INLINE_TYPES = ["role", "user", "group"]
_NAME_PROPERTIES = [
    ("role", "RoleName"),
    ("user", "UserName"),
    ("instanceprofile", "InstanceProfileName"),
    ("managedpolicy", "ManagedPolicyName"),
    ("policy", "PolicyName"),
    ("rolepolicy", "PolicyName"),
    ("userpolicy", "PolicyName"),
    ("grouppolicy", "PolicyName"),
]


def _errors(resource, instance):
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual(f"aws_iam_{resource}"))
    if resource == "policy":
        instance = {"Roles": ["r"], **instance}
    return list(Validator(translate_custom_keywords(patched)).iter_errors(instance))


def _inline(name):
    return {"Policies": [{"PolicyName": name, "PolicyDocument": {}}]}


# ------------------------------------------------------------------- names


@pytest.mark.parametrize("resource, prop", _NAME_PROPERTIES)
def test_name_valid(resource, prop):
    assert _errors(resource, {prop: "App1+=,.@_-"}) == []


# The specified value for policyName is invalid. It must contain only alphanumeric
# characters and/or the following: +=,.@_-
@pytest.mark.parametrize("name", ["テスト用", "my name"])
@pytest.mark.parametrize("resource, prop", _NAME_PROPERTIES)
def test_name_invalid(resource, prop, name):
    assert _errors(resource, {prop: name})


@pytest.mark.parametrize("name", ["App1+=,.@_-", "a" * 128])
@pytest.mark.parametrize("resource", _INLINE_TYPES)
def test_inline_policy_name_valid(resource, name):
    assert _errors(resource, _inline(name)) == []


# The specified value for policyName is invalid. ...
# Value at 'policyName' failed to satisfy constraint: Member must have length less than or
# equal to 128
@pytest.mark.parametrize("name", ["テスト用", "a" * 129])
@pytest.mark.parametrize("resource", _INLINE_TYPES)
def test_inline_policy_name_invalid(resource, name):
    assert _errors(resource, _inline(name))


def test_managed_policy_name_length():
    assert _errors("managedpolicy", {"ManagedPolicyName": "a" * 128}) == []
    # Value at 'policyName' failed to satisfy constraint: Member must have length less than or
    # equal to 128
    assert _errors("managedpolicy", {"ManagedPolicyName": "a" * 129})


# ------------------------------------------------------------------- paths


@pytest.mark.parametrize("path", ["/", "///", "/a/", "/a//b/", "/a_=,.@-1/", "/service-role/"])
@pytest.mark.parametrize("resource", _PATH_TYPES)
def test_path_valid(resource, path):
    assert _errors(resource, {"Path": path}) == []


# The specified value for path is invalid. It must begin and end with / and contain only
# alphanumeric characters and/or / characters.
@pytest.mark.parametrize("path", ["/a", "a/", "//", "/a b/", "/テスト/"])
@pytest.mark.parametrize("resource", _PATH_TYPES)
def test_path_invalid(resource, path):
    assert _errors(resource, {"Path": path})


@pytest.mark.parametrize("path", ["/a/aws-service-role/", "/AWS-Service-Role/"])
def test_unreserved_role_path_valid(path):
    assert _errors("role", {"Path": path}) == []


# Paths beginning with '/aws-service-role' are reserved for AWS Service Linked Roles
@pytest.mark.parametrize("path", ["/aws-service-role/", "/aws-service-rolex/"])
def test_reserved_role_path_invalid(path):
    assert _errors("role", {"Path": path})


# Only roles are refused; the other entities are created with this path.
@pytest.mark.parametrize("resource", ["user", "group", "instanceprofile", "managedpolicy"])
def test_reserved_role_path_on_other_entities_valid(resource):
    assert _errors(resource, {"Path": "/aws-service-role/"}) == []


# --------------------------------------------------- managed policy references


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:iam::aws:policy/ReadOnlyAccess",
        "arn:aws:iam::AWS:policy/ReadOnlyAccess",
        "arn:aws-us-gov:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        "arn:aws-cn:iam::123456789012:policy/x/y/boundary",
    ],
)
@pytest.mark.parametrize("resource", ["role", "user"])
def test_permissions_boundary_valid(resource, arn):
    assert _errors(resource, {"PermissionsBoundary": arn}) == []


@pytest.mark.parametrize(
    "arn",
    [
        # ARN arn:aws:iam::123456789012:role/boundary is not valid.
        "arn:aws:iam::123456789012:role/boundary",
        # Invalid ARN:  Could not be parsed!
        "not-an-arn-but-long-enough",
    ],
)
@pytest.mark.parametrize("resource", ["role", "user"])
def test_permissions_boundary_invalid(resource, arn):
    assert _errors(resource, {"PermissionsBoundary": arn})


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
        "arn:aws:iam::123456789012:policy/aws-service-role-like",
    ],
)
@pytest.mark.parametrize("resource", _INLINE_TYPES)
def test_managed_policy_arn_valid(resource, arn):
    assert _errors(resource, {"ManagedPolicyArns": [arn]}) == []


# Cannot attach AWS reserved policy to an IAM role.
@pytest.mark.parametrize("partition", ["aws", "aws-cn", "aws-us-gov"])
@pytest.mark.parametrize("resource", _INLINE_TYPES)
def test_reserved_managed_policy_arn_invalid(resource, partition):
    arn = f"arn:{partition}:iam::aws:policy/aws-service-role/AmazonECSServiceRolePolicy"
    assert _errors(resource, {"ManagedPolicyArns": [arn]})


# ---------------------------------------------------------- service-linked role


@pytest.mark.parametrize(
    "service",
    ["autoscaling.amazonaws.com", "custom-resource.application-autoscaling.amazonaws.com"],
)
def test_service_linked_role_service_name_valid(service):
    assert _errors("servicelinkedrole", {"AWSServiceName": service}) == []


# elasticloadbalancing is not a valid AWS service name (Service Principal)
def test_service_linked_role_service_name_invalid():
    assert _errors("servicelinkedrole", {"AWSServiceName": "elasticloadbalancing"})
