"""Manual patch constraints on AWS::ElasticLoadBalancingV2::ListenerRule."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


_AUTH = {
    "AuthenticationRequestExtraParams": {"type": "object"},
    "SessionTimeout": _STR,
}
_VALUES = {"RegexValues": _ref("ListOfStrings"), "Values": _ref("ListOfStrings")}

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "Actions": _list(_ref("Action")),
        "Conditions": _list(_ref("RuleCondition")),
        "ListenerArn": _STR,
        "Priority": _INT,
    },
    "definitions": {
        "Action": _obj(
            AuthenticateCognitoConfig=_ref("AuthenticateCognitoConfig"),
            AuthenticateOidcConfig=_ref("AuthenticateOidcConfig"),
            FixedResponseConfig=_ref("FixedResponseConfig"),
            ForwardConfig=_ref("ForwardConfig"),
            Order=_INT,
            RedirectConfig=_ref("RedirectConfig"),
            TargetGroupArn=_STR,
            Type=_STR,
        ),
        "AuthenticateCognitoConfig": _obj(**_AUTH),
        "AuthenticateOidcConfig": _obj(
            AuthorizationEndpoint=_STR,
            Issuer=_STR,
            TokenEndpoint=_STR,
            UserInfoEndpoint=_STR,
            **_AUTH,
        ),
        "FixedResponseConfig": _obj(ContentType=_STR, StatusCode=_STR),
        "ForwardConfig": _obj(
            TargetGroupStickinessConfig=_ref("TargetGroupStickinessConfig"),
            TargetGroups=_list(_ref("TargetGroupTuple")),
        ),
        "HostHeaderConfig": _obj(**_VALUES),
        "HttpHeaderConfig": _obj(HttpHeaderName=_STR, **_VALUES),
        "HttpRequestMethodConfig": _obj(Values=_ref("ListOfStrings")),
        "ListOfStrings": _list(_STR),
        "PathPatternConfig": _obj(**_VALUES),
        "QueryStringConfig": _obj(Values=_list(_obj(Key=_STR, Value=_STR))),
        "RedirectConfig": _obj(
            Host=_STR, Path=_STR, Port=_STR, Protocol=_STR, Query=_STR, StatusCode=_STR
        ),
        "RuleCondition": _obj(
            Field=_STR,
            HostHeaderConfig=_ref("HostHeaderConfig"),
            HttpHeaderConfig=_ref("HttpHeaderConfig"),
            HttpRequestMethodConfig=_ref("HttpRequestMethodConfig"),
            PathPatternConfig=_ref("PathPatternConfig"),
            QueryStringConfig=_ref("QueryStringConfig"),
            SourceIpConfig=_ref("SourceIpConfig"),
            **_VALUES,
        ),
        "SourceIpConfig": _obj(Values=_list(_STR)),
        "TargetGroupStickinessConfig": _obj(DurationSeconds=_INT, Enabled=_BOOL),
        "TargetGroupTuple": _obj(TargetGroupArn=_STR, Weight=_INT),
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_elasticloadbalancingv2_listenerrule")
    )
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="plain",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "Path-Pattern", "Values": ["/a"]}],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="field upper",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "Values": ["/a"]}],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="legacy values",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "host-header", "Values": ["a.example.com"]}],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="legacy host values",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "host-header",
                        "HostHeaderConfig": {"RegexValues": ["^a\\.example\\.com$"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="host regex",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {"Field": "host-header", "HostHeaderConfig": {"Values": ["*.example.com"]}}
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="host wildcard",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "host-header",
                        "HostHeaderConfig": {
                            "Values": [
                                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com"
                            ]
                        },
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="host 128",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "host-header",
                        "HostHeaderConfig": {
                            "Values": [
                                "a.example.com",
                                "b.example.com",
                                "c.example.com",
                                "d.example.com",
                                "e.example.com",
                            ]
                        },
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="5 values in one",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a", "/b", "/c"]}},
                    {
                        "Field": "host-header",
                        "HostHeaderConfig": {
                            "Values": ["a.example.com", "b.example.com", "c.example.com"]
                        },
                    },
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="6 split (not caught)",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "http-header",
                        "HttpHeaderConfig": {
                            "HttpHeaderName": "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
                            "Values": ["a"],
                        },
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="header 40",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "http-header",
                        "HttpHeaderConfig": {"HttpHeaderName": "Hostname", "Values": ["a"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="header Hostname",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "http-request-method",
                        "HttpRequestMethodConfig": {"Values": ["GET", "POST"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="method GET",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "host-header", "RegexValues": ["^a$"]}],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="regex on host top",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "query-string",
                        "QueryStringConfig": {"Values": [{"Key": "a", "Value": "b"}]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="query ok",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "source-ip",
                        "SourceIpConfig": {"Values": ["10.0.0.0/8", "2001:db8::/32"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="sip ok",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [
                    {
                        "Type": "authenticate-cognito",
                        "Order": 1,
                        "AuthenticateCognitoConfig": {
                            "UserPoolArn": "arn:up",
                            "UserPoolClientId": "c",
                            "UserPoolDomain": "d",
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
            },
            id="auth+forward",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Host": "x.example.com"},
                    }
                ],
            },
            id="redirect host",
        ),
    ],
)
def test_accepts(validator, rule):
    assert list(validator.iter_errors(rule)) == []


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="no conds",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "header",
                        "HttpHeaderConfig": {"HttpHeaderName": "X-Test", "Values": ["a"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="field header",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {"Field": "path-pattern", "HostHeaderConfig": {"Values": ["example.com"]}}
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="wrong cfg",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "host-header", "HostHeaderConfig": {"Values": []}}],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="host empty",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "host-header",
                        "HostHeaderConfig": {"Values": ["a.example.com"], "RegexValues": ["^a$"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="host both",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "path-pattern",
                        "PathPatternConfig": {"Values": ["/a"], "RegexValues": ["^/a$"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="path both",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {"Field": "host-header", "HostHeaderConfig": {"Values": ["example"]}}
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="host no dot",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "host-header",
                        "HostHeaderConfig": {
                            "Values": [
                                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com"
                            ]
                        },
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="host 129",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "host-header",
                        "HostHeaderConfig": {
                            "Values": [
                                "a.example.com",
                                "b.example.com",
                                "c.example.com",
                                "d.example.com",
                                "e.example.com",
                                "f.example.com",
                            ]
                        },
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="6 values in one",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "http-header",
                        "HttpHeaderConfig": {
                            "HttpHeaderName": "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
                            "Values": ["a"],
                        },
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="header 41",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "http-header",
                        "HttpHeaderConfig": {"HttpHeaderName": "Host", "Values": ["example.com"]},
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="header Host",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {"Field": "http-request-method", "HttpRequestMethodConfig": {"Values": ["get"]}}
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="method get",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "http-request-method",
                        "HttpRequestMethodConfig": {
                            "Values": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
                        },
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="method 41",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {
                        "Field": "query-string",
                        "QueryStringConfig": {"Values": [{"Key": "a", "Value": "b"}]},
                        "RegexValues": ["^a$"],
                    }
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="regex on query",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "source-ip", "SourceIpConfig": {"Values": ["10.0.0.1"]}}],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="sip no prefix",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [
                    {"Field": "source-ip", "SourceIpConfig": {"Values": ["255.255.255.255/32"]}}
                ],
                "Actions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="sip broadcast",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Protocol": "HTTPS"},
                        "Order": 1,
                    },
                    {
                        "Type": "fixed-response",
                        "FixedResponseConfig": {"StatusCode": "200"},
                        "Order": 2,
                    },
                ],
            },
            id="redirect+fixed",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 1},
                    {
                        "Type": "fixed-response",
                        "FixedResponseConfig": {"StatusCode": "200"},
                        "Order": 2,
                    },
                ],
            },
            id="forward+fixed",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [
                    {
                        "Type": "authenticate-cognito",
                        "AuthenticateCognitoConfig": {
                            "UserPoolArn": "arn:up",
                            "UserPoolClientId": "c",
                            "UserPoolDomain": "d",
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg"},
                ],
            },
            id="2 actions no order",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [{"Type": "fixed-response"}],
            },
            id="fixed no cfg",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "a", "Weight": 1000}]
                        },
                    }
                ],
            },
            id="weight 1000",
        ),
        pytest.param(
            {
                "ListenerArn": "arn:l",
                "Priority": 1,
                "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/a"]}}],
                "Actions": [{"Type": "redirect", "RedirectConfig": {"StatusCode": "HTTP_301"}}],
            },
            id="redirect loop",
        ),
    ],
)
def test_rejects(validator, rule):
    assert list(validator.iter_errors(rule)) != []
