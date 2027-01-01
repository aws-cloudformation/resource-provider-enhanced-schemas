"""Manual patch constraints on AWS::Cognito::IdentityPool and IdentityPoolRoleAttachment."""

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


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


ROLE_ATTACHMENT = {
    "type": "object",
    "properties": {
        "RoleMappings": {"patternProperties": {"^.+$": _ref("RoleMapping")}},
        "Roles": {"patternProperties": {"^.+$": _STR}},
    },
    "definitions": {
        "MappingRule": _obj(MatchType=_STR),
        "RoleMapping": _obj(
            AmbiguousRoleResolution=_STR,
            RulesConfiguration=_obj(Rules=_list(_ref("MappingRule"))),
            Type=_STR,
        ),
    },
}
ROLE = "arn:aws:iam::123456789012:role/r"


def _mapping(**mapping):
    return {"RoleMappings": {"graph.facebook.com": mapping}}


def _rules(*match_types):
    return {"Rules": [{"MatchType": m} for m in match_types]}


@pytest.mark.parametrize(
    "name, valid",
    [
        pytest.param("cognito-idp.us-east-1.amazonaws.com/us-east-1_abcdefghi", True, id="full"),
        # Invalid Cognito Identity Provider
        pytest.param("us-east-1_abcdefghi", False, id="user pool ID"),
        pytest.param("cognito-idp.us-east-1.amazonaws.com", False, id="host only"),
    ],
)
def test_identity_pool_provider_name(name, valid):
    base = {
        "type": "object",
        "properties": {"CognitoIdentityProviders": _list(_ref("CognitoIdentityProvider"))},
        "definitions": {"CognitoIdentityProvider": _obj(ProviderName=_STR)},
    }
    validator = _validator(base, "aws_cognito_identitypool")
    pool = {"CognitoIdentityProviders": [{"ProviderName": name}]}
    assert (list(validator.iter_errors(pool)) == []) is valid


@pytest.fixture(scope="module")
def role_attachment():
    return _validator(ROLE_ATTACHMENT, "aws_cognito_identitypoolroleattachment")


@pytest.mark.parametrize(
    "attachment",
    [
        pytest.param({}, id="empty"),
        pytest.param({"Roles": {"authenticated": ROLE, "unauthenticated": ROLE}}, id="roles"),
        pytest.param(_mapping(Type="Token", AmbiguousRoleResolution="Deny"), id="token"),
        pytest.param(
            _mapping(
                Type="Rules",
                AmbiguousRoleResolution="Deny",
                RulesConfiguration=_rules("Equals", "Contains", "StartsWith", "NotEqual"),
            ),
            id="rules",
        ),
    ],
)
def test_role_attachment_valid(role_attachment, attachment):
    assert list(role_attachment.iter_errors(attachment)) == []


@pytest.mark.parametrize(
    "attachment",
    [
        # Value '{admin=...}' at 'roles' failed to satisfy constraint: Map keys must satisfy
        # constraint
        pytest.param({"Roles": {"admin": ROLE}}, id="role key"),
        # AmbiguousRoleResolution must be specified for Rules
        pytest.param(
            _mapping(Type="Rules", RulesConfiguration=_rules("Equals")),
            id="rules without AmbiguousRoleResolution",
        ),
        # AmbiguousRoleResolution must be specified for Token
        pytest.param(_mapping(Type="Token"), id="token without AmbiguousRoleResolution"),
        # RuleConfiguration is required for Rules
        pytest.param(
            _mapping(Type="Rules", AmbiguousRoleResolution="Deny"), id="rules without rules"
        ),
        # ... rules.1.member.matchType' failed to satisfy constraint: Member must satisfy enum
        # value set: [NotEqual, StartsWith, Contains, Equals]
        pytest.param(
            _mapping(
                Type="Rules",
                AmbiguousRoleResolution="Deny",
                RulesConfiguration=_rules("Matches"),
            ),
            id="match type",
        ),
    ],
)
def test_role_attachment_invalid(role_attachment, attachment):
    assert list(role_attachment.iter_errors(attachment))
