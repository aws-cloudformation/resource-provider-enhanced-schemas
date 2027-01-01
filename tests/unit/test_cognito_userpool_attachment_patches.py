"""Manual patch constraints on AWS::Cognito::UserPoolRiskConfigurationAttachment,
LogDeliveryConfiguration and ManagedLoginBranding."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_BOOL = {"type": "boolean"}
_OBJ = {"type": "object"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


RISK = {
    "type": "object",
    "properties": {
        "AccountTakeoverRiskConfiguration": _obj(
            Actions=_obj(
                LowAction=_ref("AccountTakeoverActionType"),
                MediumAction=_ref("AccountTakeoverActionType"),
                HighAction=_ref("AccountTakeoverActionType"),
            )
        ),
        "CompromisedCredentialsRiskConfiguration": _ref(
            "CompromisedCredentialsRiskConfigurationType"
        ),
        "RiskExceptionConfiguration": _ref("RiskExceptionConfigurationType"),
    },
    "definitions": {
        "AccountTakeoverActionType": _obj(EventAction=_STR),
        "CompromisedCredentialsActionsType": _obj(EventAction=_STR),
        "CompromisedCredentialsRiskConfigurationType": _obj(
            Actions=_ref("CompromisedCredentialsActionsType"), EventFilter=_list(_STR)
        ),
        "RiskExceptionConfigurationType": _obj(
            BlockedIPRangeList=_list(_STR), SkippedIPRangeList=_list(_STR)
        ),
    },
}


def _takeover(**actions):
    actions = {k: {"EventAction": v} for k, v in actions.items()}
    return {"AccountTakeoverRiskConfiguration": {"Actions": actions}}


def _compromised(action, *events):
    return {
        "CompromisedCredentialsRiskConfiguration": {
            "Actions": {"EventAction": action},
            "EventFilter": list(events),
        }
    }


def _ranges(**lists):
    return {"RiskExceptionConfiguration": lists}


@pytest.fixture(scope="module")
def risk():
    return _validator(RISK, "aws_cognito_userpoolriskconfigurationattachment")


@pytest.mark.parametrize(
    "config",
    [
        pytest.param(
            _takeover(LowAction="NO_ACTION", MediumAction="MFA_IF_CONFIGURED", HighAction="BLOCK"),
            id="takeover actions",
        ),
        pytest.param(_takeover(HighAction="MFA_REQUIRED"), id="MFA_REQUIRED"),
        pytest.param(
            _compromised("NO_ACTION", "SIGN_IN", "PASSWORD_CHANGE", "SIGN_UP"), id="all events"
        ),
        pytest.param(_compromised("BLOCK", "SIGN_IN"), id="block"),
        pytest.param(
            _ranges(SkippedIPRangeList=["2001:DB8::/32", "203.0.113.7/32", "198.51.100.9/24"]),
            id="skipped ranges",
        ),
    ],
)
def test_risk_configuration_valid(risk, config):
    assert list(risk.iter_errors(config)) == []


@pytest.mark.parametrize(
    "config",
    [
        # Value 'ALLOW' at 'accountTakeoverRiskConfiguration.actions.lowAction.eventAction' failed
        # to satisfy constraint: Member must satisfy enum value set: [MFA_IF_CONFIGURED, BLOCK,
        # NO_ACTION, MFA_REQUIRED]
        pytest.param(_takeover(LowAction="ALLOW"), id="low action"),
        pytest.param(_takeover(MediumAction="ALLOW"), id="medium action"),
        pytest.param(_takeover(HighAction="ALLOW"), id="high action"),
        # Value 'MFA_REQUIRED' at 'compromisedCredentialsRiskConfiguration.actions.eventAction'
        # failed to satisfy constraint: Member must satisfy enum value set: [BLOCK, NO_ACTION]
        pytest.param(_compromised("MFA_REQUIRED", "SIGN_IN"), id="compromised action"),
        # Value '[DELETE_USER]' at 'compromisedCredentialsRiskConfiguration.eventFilter' failed to
        # satisfy constraint: ... enum value set: [SIGN_IN, PASSWORD_CHANGE, SIGN_UP]
        pytest.param(_compromised("BLOCK", "DELETE_USER"), id="event filter"),
        # Incorrect CIDR format
        pytest.param(_ranges(BlockedIPRangeList=["203.0.113.1"]), id="blocked address"),
        pytest.param(_ranges(SkippedIPRangeList=["203.0.113.1"]), id="skipped address"),
    ],
)
def test_risk_configuration_invalid(risk, config):
    assert list(risk.iter_errors(config))


def test_log_delivery_unique_event_source():
    # Following event sources appear more then once in a request: [userNotification].
    patches = {p["path"]: p["value"] for p in _load_manual("aws_cognito_logdeliveryconfiguration")}
    assert patches == {"/properties/LogConfigurations/uniqueKeys": ["EventSource"]}


# useCognitoProvidedValues or settings should be specified (but not both)
@pytest.mark.parametrize(
    "branding, valid",
    [
        pytest.param({"UseCognitoProvidedValues": True}, True, id="Cognito values"),
        pytest.param({"Settings": {}}, True, id="settings"),
        pytest.param({"UseCognitoProvidedValues": False, "Settings": {}}, True, id="false"),
        pytest.param({}, False, id="neither"),
        pytest.param({"UseCognitoProvidedValues": False}, False, id="false without settings"),
        pytest.param({"UseCognitoProvidedValues": True, "Settings": {}}, False, id="both"),
    ],
)
def test_managed_login_branding(branding, valid):
    base = {
        "type": "object",
        "properties": {"Settings": _OBJ, "UseCognitoProvidedValues": _BOOL},
    }
    validator = _validator(base, "aws_cognito_managedloginbranding")
    assert (list(validator.iter_errors(branding)) == []) is valid
