"""Manual patch constraints on AWS::Cognito::UserPool."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_OBJ = {"type": "object"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


BASE = {
    "type": "object",
    "properties": {
        "AccountRecoverySetting": _ref("AccountRecoverySetting"),
        "AdminCreateUserConfig": _obj(
            InviteMessageTemplate=_ref("InviteMessageTemplate"), UnusedAccountValidityDays=_INT
        ),
        "AliasAttributes": _list(_STR),
        "AutoVerifiedAttributes": _list(_STR),
        "EnabledMfas": _list(_STR),
        "LambdaConfig": _ref("LambdaConfig"),
        "MfaConfiguration": _STR,
        "Policies": _obj(
            PasswordPolicy=_obj(TemporaryPasswordValidityDays=_INT),
            SignInPolicy=_ref("SignInPolicy"),
        ),
        "Schema": _list(_ref("SchemaAttribute")),
        "SmsConfiguration": _OBJ,
        "UserAttributeUpdateSettings": _obj(AttributesRequireVerificationBeforeUpdate=_list(_STR)),
        "UserPoolAddOns": _obj(AdvancedSecurityMode=_STR),
        "UserPoolName": _STR,
        "UserPoolTier": _STR,
        "UsernameAttributes": _list(_STR),
        "WebAuthnRelyingPartyID": _STR,
    },
    "definitions": {
        "AccountRecoverySetting": _obj(RecoveryMechanisms=_list(_obj(Name=_STR, Priority=_INT))),
        "InviteMessageTemplate": _obj(EmailMessage=_STR, SMSMessage=_STR),
        "LambdaConfig": _obj(
            CustomEmailSender=_obj(LambdaArn=_STR),
            CustomSMSSender=_obj(LambdaArn=_STR),
            KMSKeyID=_STR,
            PreTokenGenerationConfig=_obj(LambdaVersion=_STR),
        ),
        "SchemaAttribute": _obj(AttributeDataType=_STR, Name=_STR),
        "SignInPolicy": _obj(AllowedFirstAuthFactors=_list(_STR)),
    },
}

SMS = {"SnsCallerArn": "arn:aws:iam::123456789012:role/sns", "ExternalId": "x"}
SENDER = {"LambdaArn": "arn:aws:lambda:us-east-1:123456789012:function:f"}
KEY = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"


def _recovery(*pairs):
    items = [{"Name": n, "Priority": p} for n, p in pairs]
    return {"AccountRecoverySetting": {"RecoveryMechanisms": items}}


def _schema(*pairs):
    return {"Schema": [{"Name": n, "AttributeDataType": t} for n, t in pairs]}


def _invite(**kwargs):
    return {"AdminCreateUserConfig": {"InviteMessageTemplate": kwargs}}


def _factors(*factors):
    return {"Policies": {"SignInPolicy": {"AllowedFirstAuthFactors": list(factors)}}}


def _before_update(*names):
    return {
        "UserAttributeUpdateSettings": {"AttributesRequireVerificationBeforeUpdate": list(names)}
    }


def _validity(unused, temporary):
    return {
        "AdminCreateUserConfig": {"UnusedAccountValidityDays": unused},
        "Policies": {"PasswordPolicy": {"TemporaryPasswordValidityDays": temporary}},
    }


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual("aws_cognito_userpool"))
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "pool",
    [
        pytest.param({}, id="empty"),
        pytest.param({"UserPoolName": "Pool_1 a+=,.@-"}, id="name"),
        pytest.param({"UserPoolName": " POOL\t1"}, id="name with white space"),
        pytest.param({"AliasAttributes": ["email"], "UsernameAttributes": []}, id="alias only"),
        pytest.param({"AliasAttributes": [], "UsernameAttributes": ["email"]}, id="username only"),
        pytest.param({"AutoVerifiedAttributes": ["email"]}, id="auto-verified email"),
        pytest.param(
            {"AutoVerifiedAttributes": ["email"], **_before_update("email")},
            id="verify email before update",
        ),
        pytest.param(_before_update(), id="verify nothing before update"),
        pytest.param({"MfaConfiguration": "OFF", "EnabledMfas": []}, id="MFA off"),
        pytest.param(
            {"MfaConfiguration": "OPTIONAL", "EnabledMfas": ["SOFTWARE_TOKEN_MFA"]},
            id="optional TOTP",
        ),
        pytest.param(
            {"MfaConfiguration": "ON", "EnabledMfas": ["SOFTWARE_TOKEN_MFA"]}, id="required TOTP"
        ),
        pytest.param({"MfaConfiguration": "ON", "SmsConfiguration": SMS}, id="MFA with SMS"),
        pytest.param(
            _invite(EmailMessage="{username} {####}", SMSMessage="{####} {username}"),
            id="invite messages",
        ),
        pytest.param(
            {
                "LambdaConfig": {
                    "CustomEmailSender": SENDER,
                    "CustomSMSSender": SENDER,
                    "KMSKeyID": KEY,
                }
            },
            id="custom senders with a key",
        ),
        pytest.param(_recovery(("admin_only", 1)), id="admin_only"),
        pytest.param(
            _recovery(("verified_email", 1), ("verified_phone_number", 2)), id="two mechanisms"
        ),
        pytest.param(
            _schema(
                ("email", "String"),
                ("phone_number", "String"),
                ("name", "String"),
                ("updated_at", "Number"),
                ("dept", "Number"),
            ),
            id="schema",
        ),
        pytest.param({"Schema": [{"Name": "email"}]}, id="standard attribute without a type"),
        pytest.param(_schema(("EMAIL", "Number")), id="custom attribute EMAIL"),
        pytest.param(_factors("PASSWORD", "WEB_AUTHN"), id="password and passkey"),
        pytest.param(
            {"AdminCreateUserConfig": {"UnusedAccountValidityDays": 7}}, id="unused validity alone"
        ),
        pytest.param(_validity(0, 7), id="unused validity 0"),
        pytest.param(_validity(7, 0), id="temporary validity 0"),
        pytest.param(
            {
                "AdminCreateUserConfig": {"UnusedAccountValidityDays": 7},
                "Policies": {"PasswordPolicy": {}},
            },
            id="unused validity with a password policy",
        ),
        pytest.param({"WebAuthnRelyingPartyID": "Example.COM"}, id="relying party"),
    ],
)
def test_user_pool_valid(validator, pool):
    assert list(validator.iter_errors(pool)) == []


@pytest.mark.parametrize(
    "pool",
    [
        # Value '????' at 'poolName' failed to satisfy constraint
        pytest.param({"UserPoolName": "テスト用"}, id="name characters"),
        # Only one of the aliasAttributes or usernameAttributes can be set in a User pool.
        pytest.param(
            {"AliasAttributes": ["email"], "UsernameAttributes": ["email"]}, id="alias and username"
        ),
        # All attributes in AttributesRequireVerificationBeforeUpdate must exist in
        # AutoVerifiedAttributes
        pytest.param(_before_update("email"), id="verify email, not auto-verified"),
        pytest.param(
            {"AutoVerifiedAttributes": ["email"], **_before_update("phone_number")},
            id="verify phone number, not auto-verified",
        ),
        pytest.param(
            {
                "AutoVerifiedAttributes": ["phone_number"],
                "SmsConfiguration": SMS,
                **_before_update("email"),
            },
            id="verify email, only phone number auto-verified",
        ),
        pytest.param(_before_update("phone_number"), id="verify phone number, none auto-verified"),
        # Invalid MFA configuration given, can't turn off MFA and configure an MFA together.
        pytest.param(
            {"MfaConfiguration": "OFF", "EnabledMfas": ["SOFTWARE_TOKEN_MFA"]}, id="MFA off, TOTP"
        ),
        pytest.param({"EnabledMfas": ["SOFTWARE_TOKEN_MFA"]}, id="no MfaConfiguration, TOTP"),
        # SMS configuration and Auto verification for phone_number are required when MFA is
        # required/optional
        pytest.param({"MfaConfiguration": "ON"}, id="MFA on without a factor"),
        pytest.param({"MfaConfiguration": "OPTIONAL"}, id="MFA optional without a factor"),
        pytest.param({"MfaConfiguration": "ON", "EnabledMfas": []}, id="MFA on, empty factors"),
        # Value 'Welcome aboard.' at 'adminCreateUserConfig.inviteMessage.emailMessage' failed to
        # satisfy constraint
        pytest.param(_invite(EmailMessage="Hello {username}."), id="invite email without a code"),
        # Value 'Welcome aboard.' at 'adminCreateUserConfig.inviteMessage.smsMessage' failed to
        # satisfy constraint
        pytest.param(_invite(SMSMessage="Hello {username}."), id="invite SMS without a code"),
        # Email message body should have {username} which will be replaced by code
        pytest.param(_invite(EmailMessage="Your code is {####}"), id="invite email, no username"),
        # SMS message should have {username} which will be replaced by code
        pytest.param(_invite(SMSMessage="Your code is {####}"), id="invite SMS, no username"),
        # KMSKeyId parameter is required when Custom SMS/Email Lambda trigger is used.
        pytest.param({"LambdaConfig": {"CustomEmailSender": SENDER}}, id="email sender, no key"),
        pytest.param({"LambdaConfig": {"CustomSMSSender": SENDER}}, id="SMS sender, no key"),
        # Account Recovery Setting cannot use admin_only setting with any other recovery mechanisms.
        pytest.param(
            _recovery(("admin_only", 1), ("verified_email", 2)), id="admin_only with another"
        ),
        # You can not change AttributeDataType or set developerOnlyAttribute for standard schema
        # attribute email
        pytest.param(_schema(("email", "Number")), id="email type"),
        pytest.param(_schema(("name", "Number")), id="name type"),
        pytest.param(_schema(("phone_number", "Number")), id="phone_number type"),
        pytest.param(_schema(("updated_at", "String")), id="updated_at type"),
        # Please use TemporaryPasswordValidityDays in PasswordPolicy instead of
        # UnusedAccountValidityDays
        pytest.param(_validity(7, 7), id="both validity settings"),
        # RelyingPartyId contains invalid characters
        pytest.param({"WebAuthnRelyingPartyID": "https://example.com"}, id="relying party URL"),
        pytest.param({"WebAuthnRelyingPartyID": "example.com/path"}, id="relying party path"),
    ],
)
def test_user_pool_invalid(validator, pool):
    assert list(validator.iter_errors(pool))


def test_user_pool_unique_keys():
    patches = {p["path"]: p["value"] for p in _load_manual("aws_cognito_userpool")}
    recovery = "/definitions/AccountRecoverySetting/properties/RecoveryMechanisms"
    # Duplicate custom attribute names custom:dept are not allowed in a user pool schema.
    assert patches["/properties/Schema/uniqueKeys"] == ["Name"]
    # Account Recovery Setting cannot have duplicate priorities or recovery mechanisms.
    assert patches[f"{recovery}/uniqueKeys"] == ["Priority"]
    assert patches[f"{recovery}/allOf"][0] == {"uniqueKeys": ["Name"]}
