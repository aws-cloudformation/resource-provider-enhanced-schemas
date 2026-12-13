"""Manual patch constraints on AWS::ElasticLoadBalancingV2::Listener."""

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

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "AlpnPolicy": _list(_STR),
        "Certificates": _list(_ref("Certificate")),
        "DefaultActions": _list(_ref("Action")),
        "ListenerAttributes": _list(_ref("ListenerAttribute")),
        "LoadBalancerArn": _STR,
        "MutualAuthentication": _ref("MutualAuthentication"),
        "Port": _INT,
        "Protocol": _STR,
        "SslPolicy": _STR,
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
        "Certificate": _obj(CertificateArn=_STR),
        "FixedResponseConfig": _obj(ContentType=_STR, StatusCode=_STR),
        "ForwardConfig": _obj(
            TargetGroupStickinessConfig=_ref("TargetGroupStickinessConfig"),
            TargetGroups=_list(_ref("TargetGroupTuple")),
        ),
        "ListenerAttribute": _obj(Key=_STR, Value=_STR),
        "MutualAuthentication": _obj(
            AdvertiseTrustStoreCaNames=_STR,
            IgnoreClientCertificateExpiry=_BOOL,
            Mode=_STR,
            TrustStoreArn=_STR,
        ),
        "RedirectConfig": _obj(
            Host=_STR, Path=_STR, Port=_STR, Protocol=_STR, Query=_STR, StatusCode=_STR
        ),
        "TargetGroupStickinessConfig": _obj(DurationSeconds=_INT, Enabled=_BOOL),
        "TargetGroupTuple": _obj(TargetGroupArn=_STR, Weight=_INT),
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_elasticloadbalancingv2_listener")
    )
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "listener",
    [
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="plain",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="https",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [],
            },
            id="http cert empty",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {"Mode": "off"},
            },
            id="https mtls off",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "TLS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "AlpnPolicy": ["HTTP2Preferred"],
            },
            id="tls alpn",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "TLS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "AlpnPolicy": ["http2preferred"],
            },
            id="tls alpn lower",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="no port no proto",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Protocol": "GENEVE",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="geneve no port",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {"Mode": "Verify"},
            },
            id="mtls Verify upper (lenient)",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {"Mode": "verify", "TrustStoreArn": "arn:ts"},
            },
            id="mtls verify ts",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {
                    "Mode": "verify",
                    "TrustStoreArn": "arn:ts",
                    "IgnoreClientCertificateExpiry": True,
                    "AdvertiseTrustStoreCaNames": "on",
                },
            },
            id="mtls verify all",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {
                    "Mode": "passthrough",
                    "IgnoreClientCertificateExpiry": False,
                },
            },
            id="mtls pass ignore false",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {"Mode": "off", "AdvertiseTrustStoreCaNames": "off"},
            },
            id="mtls off advertise off",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {"Key": "routing.http.response.server.enabled", "Value": "True"}
                ],
            },
            id="server bool True",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "TCP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "ListenerAttributes": [{"Key": "tcp.idle_timeout.seconds", "Value": "60"}],
            },
            id="tcp idle 60",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {
                        "Key": "routing.http.response.x_content_type_options.header_value",
                        "Value": "nosniff",
                    }
                ],
            },
            id="xcto nosniff",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {"Key": "routing.http.response.x_frame_options.header_value", "Value": "DENY"}
                ],
            },
            id="xfo deny",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {
                        "Key": "routing.http.response.x_frame_options.header_value",
                        "Value": "sameorigin",
                    }
                ],
            },
            id="xfo sameorigin lower",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {
                        "Key": "routing.http.request.x_amzn_tls_version.header_name",
                        "Value": "X-Amzn-Tls-Version",
                    }
                ],
            },
            id="header ok",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "200"}}
                ],
            },
            id="fixed cfg",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "fixed-response",
                        "FixedResponseConfig": {
                            "StatusCode": "200",
                            "ContentType": "application/json",
                        },
                    }
                ],
            },
            id="fixed ct json",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "fixed-response",
                        "FixedResponseConfig": {"StatusCode": "200", "ContentType": "Text/Plain"},
                    }
                ],
            },
            id="fixed ct upper",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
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
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="2 actions order",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="1 action no order",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [
                                {"TargetGroupArn": "arn:0", "Weight": 1},
                                {"TargetGroupArn": "arn:1", "Weight": 1},
                                {"TargetGroupArn": "arn:2", "Weight": 1},
                                {"TargetGroupArn": "arn:3", "Weight": 1},
                                {"TargetGroupArn": "arn:4", "Weight": 1},
                            ]
                        },
                    }
                ],
            },
            id="tg 5",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1", "Weight": 999}]
                        },
                    }
                ],
            },
            id="weight 999",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [
                                {"TargetGroupArn": "arn:1", "Weight": 0},
                                {"TargetGroupArn": "arn:2", "Weight": 1},
                            ]
                        },
                    }
                ],
            },
            id="weight 0 of 2",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {"TargetGroups": [{"TargetGroupArn": "arn:1"}]},
                    }
                ],
            },
            id="single no weight",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1"}],
                            "TargetGroupStickinessConfig": {
                                "Enabled": True,
                                "DurationSeconds": 3600,
                            },
                        },
                    }
                ],
            },
            id="stick 3600",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1"}],
                            "TargetGroupStickinessConfig": {"Enabled": False},
                        },
                    }
                ],
            },
            id="stick off no dur",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "TLS",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1", "Weight": 1}],
                            "TargetGroupStickinessConfig": {"Enabled": False},
                        },
                    }
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="tls stick off",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1", "Weight": 1}],
                            "TargetGroupStickinessConfig": {
                                "Enabled": True,
                                "DurationSeconds": 3600,
                            },
                        },
                    }
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="https stick",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-oidc",
                        "Order": 1,
                        "AuthenticateOidcConfig": {
                            "Issuer": "https://idp",
                            "AuthorizationEndpoint": "https://idp/a",
                            "TokenEndpoint": "https://idp/t",
                            "UserInfoEndpoint": "https://idp/u",
                            "ClientId": "c",
                            "ClientSecret": "s",
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="oidc ok",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-oidc",
                        "Order": 1,
                        "AuthenticateOidcConfig": {
                            "Issuer": "https://idp",
                            "AuthorizationEndpoint": "https://idp/a",
                            "TokenEndpoint": "https://idp/t",
                            "UserInfoEndpoint": "https://idp/u",
                            "ClientId": "c",
                            "ClientSecret": "s",
                            "AuthenticationRequestExtraParams": {
                                "p0": "v",
                                "p1": "v",
                                "p2": "v",
                                "p3": "v",
                                "p4": "v",
                                "p5": "v",
                                "p6": "v",
                                "p7": "v",
                                "p8": "v",
                                "p9": "v",
                            },
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="oidc 10 params",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-oidc",
                        "Order": 1,
                        "AuthenticateOidcConfig": {
                            "Issuer": "https://idp",
                            "AuthorizationEndpoint": "https://idp/a",
                            "TokenEndpoint": "https://idp/t",
                            "UserInfoEndpoint": "https://idp/u",
                            "ClientId": "c",
                            "ClientSecret": "s",
                            "SessionTimeout": "604800",
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="session 604800",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {
                            "StatusCode": "HTTP_301",
                            "Protocol": "HTTPS",
                            "Port": "443",
                        },
                    }
                ],
            },
            id="redirect https",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Query": "a=1"},
                    }
                ],
            },
            id="redirect query",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Path": "/new/#{path}"},
                    }
                ],
            },
            id="redirect path ok",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {
                            "StatusCode": "HTTP_301",
                            "Port": "#{port}",
                            "Host": "x",
                        },
                    }
                ],
            },
            id="redirect port ph",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {
                            "StatusCode": "HTTP_301",
                            "Protocol": "HTTP",
                            "Host": "x",
                        },
                    }
                ],
            },
            id="http to http host",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {"Type": "redirect", "RedirectConfig": {"StatusCode": "HTTP_301", "Host": "x"}}
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="https to https host",
        ),
    ],
)
def test_accepts(validator, listener):
    assert list(validator.iter_errors(listener)) == []


@pytest.mark.parametrize(
    "listener",
    [
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="http cert",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "SslPolicy": "ELBSecurityPolicy-2016-08",
            },
            id="http sslpolicy",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "MutualAuthentication": {"Mode": "off"},
            },
            id="http mtls off",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "AlpnPolicy": ["HTTP2Preferred"],
            },
            id="https alpn",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "TLS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "AlpnPolicy": ["HTTP2Preferred", "HTTP1Only"],
            },
            id="tls alpn 2",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "TLS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "AlpnPolicy": ["HTTP3"],
            },
            id="tls alpn bad",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [
                    {"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"},
                    {"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"},
                ],
            },
            id="certs 2",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
            },
            id="no port",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {"Mode": "required"},
            },
            id="mtls bad mode",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {"Mode": "verify"},
            },
            id="mtls verify no ts",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {
                    "Mode": "passthrough",
                    "IgnoreClientCertificateExpiry": True,
                },
            },
            id="mtls pass ignore",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "MutualAuthentication": {"Mode": "off", "AdvertiseTrustStoreCaNames": "on"},
            },
            id="mtls off advertise",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {"Key": "routing.http.response.server.enabled", "Value": "on"}
                ],
            },
            id="server bool on",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "TCP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "ListenerAttributes": [{"Key": "tcp.idle_timeout.seconds", "Value": "30"}],
            },
            id="tcp idle 30",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "TCP",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "ListenerAttributes": [{"Key": "tcp.idle_timeout.seconds", "Value": "6001"}],
            },
            id="tcp idle 6001",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {
                        "Key": "routing.http.response.x_content_type_options.header_value",
                        "Value": "sniff",
                    }
                ],
            },
            id="xcto sniff",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {
                        "Key": "routing.http.response.x_frame_options.header_value",
                        "Value": "ALLOW-FROM https://example.com",
                    }
                ],
            },
            id="xfo allow",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg"}],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
                "ListenerAttributes": [
                    {
                        "Key": "routing.http.request.x_amzn_tls_version.header_name",
                        "Value": "X Amzn Tls Version",
                    }
                ],
            },
            id="header space",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "fixed-response",
                        "RedirectConfig": {
                            "StatusCode": "HTTP_301",
                            "Protocol": "HTTPS",
                            "Port": "443",
                        },
                    }
                ],
            },
            id="fixed no cfg",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "redirect"}],
            },
            id="redirect no cfg",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "fixed-response",
                        "FixedResponseConfig": {"StatusCode": "200", "ContentType": "text/xml"},
                    }
                ],
            },
            id="fixed ct bad",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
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
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="2 actions no order",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [
                                {"TargetGroupArn": "arn:0", "Weight": 1},
                                {"TargetGroupArn": "arn:1", "Weight": 1},
                                {"TargetGroupArn": "arn:2", "Weight": 1},
                                {"TargetGroupArn": "arn:3", "Weight": 1},
                                {"TargetGroupArn": "arn:4", "Weight": 1},
                                {"TargetGroupArn": "arn:5", "Weight": 1},
                            ]
                        },
                    }
                ],
            },
            id="tg 6",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1", "Weight": 1000}]
                        },
                    }
                ],
            },
            id="weight 1000",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [
                                {"TargetGroupArn": "arn:1"},
                                {"TargetGroupArn": "arn:2"},
                            ]
                        },
                    }
                ],
            },
            id="multi no weight",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1"}],
                            "TargetGroupStickinessConfig": {"Enabled": True, "DurationSeconds": 0},
                        },
                    }
                ],
            },
            id="stick 0",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1"}],
                            "TargetGroupStickinessConfig": {
                                "Enabled": True,
                                "DurationSeconds": 604801,
                            },
                        },
                    }
                ],
            },
            id="stick 604801",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1"}],
                            "TargetGroupStickinessConfig": {"Enabled": True},
                        },
                    }
                ],
            },
            id="stick no dur",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "TLS",
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "ForwardConfig": {
                            "TargetGroups": [{"TargetGroupArn": "arn:1", "Weight": 1}],
                            "TargetGroupStickinessConfig": {
                                "Enabled": True,
                                "DurationSeconds": 3600,
                            },
                        },
                    }
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="tls stick",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-oidc",
                        "Order": 1,
                        "AuthenticateOidcConfig": {
                            "Issuer": "https://idp",
                            "AuthorizationEndpoint": "idp.example.com/authorize",
                            "TokenEndpoint": "https://idp/t",
                            "UserInfoEndpoint": "https://idp/u",
                            "ClientId": "c",
                            "ClientSecret": "s",
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="oidc auth no scheme",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-oidc",
                        "Order": 1,
                        "AuthenticateOidcConfig": {
                            "Issuer": "https://idp",
                            "AuthorizationEndpoint": "https://idp/a",
                            "TokenEndpoint": "http://idp/t",
                            "UserInfoEndpoint": "https://idp/u",
                            "ClientId": "c",
                            "ClientSecret": "s",
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="oidc http",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-oidc",
                        "Order": 1,
                        "AuthenticateOidcConfig": {
                            "Issuer": "https://idp",
                            "AuthorizationEndpoint": "https://idp/a",
                            "TokenEndpoint": "https://idp/t",
                            "UserInfoEndpoint": "https://idp/u",
                            "ClientId": "c",
                            "ClientSecret": "s",
                            "AuthenticationRequestExtraParams": {
                                "p0": "v",
                                "p1": "v",
                                "p2": "v",
                                "p3": "v",
                                "p4": "v",
                                "p5": "v",
                                "p6": "v",
                                "p7": "v",
                                "p8": "v",
                                "p9": "v",
                                "p10": "v",
                            },
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="oidc 11 params",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-cognito",
                        "Order": 1,
                        "AuthenticateCognitoConfig": {
                            "UserPoolArn": "arn:up",
                            "UserPoolClientId": "c",
                            "UserPoolDomain": "d",
                            "AuthenticationRequestExtraParams": {
                                "p0": "v",
                                "p1": "v",
                                "p2": "v",
                                "p3": "v",
                                "p4": "v",
                                "p5": "v",
                                "p6": "v",
                                "p7": "v",
                                "p8": "v",
                                "p9": "v",
                                "p10": "v",
                            },
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="cognito 11 params",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "authenticate-cognito",
                        "Order": 1,
                        "AuthenticateCognitoConfig": {
                            "UserPoolArn": "arn:up",
                            "UserPoolClientId": "c",
                            "UserPoolDomain": "d",
                            "SessionTimeout": "0",
                        },
                    },
                    {"Type": "forward", "TargetGroupArn": "arn:tg", "Order": 2},
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="session 0",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {
                            "StatusCode": "HTTP_301",
                            "Protocol": "#{protocol}",
                            "Host": "#{host}",
                            "Port": "#{port}",
                            "Path": "/#{path}",
                            "Query": "#{query}",
                        },
                    }
                ],
            },
            id="redirect loop",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {"Type": "redirect", "RedirectConfig": {"StatusCode": "HTTP_301"}}
                ],
            },
            id="redirect bare",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Path": "foo"},
                    }
                ],
            },
            id="redirect path rel",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {
                            "StatusCode": "HTTP_301",
                            "Path": "#{path}",
                            "Host": "x",
                        },
                    }
                ],
            },
            id="redirect path #{path}",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Port": "0", "Host": "x"},
                    }
                ],
            },
            id="redirect port 0",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Port": "65536", "Host": "x"},
                    }
                ],
            },
            id="redirect port 65536",
        ),
        pytest.param(
            {
                "LoadBalancerArn": "arn:lb",
                "Port": 443,
                "Protocol": "HTTPS",
                "DefaultActions": [
                    {
                        "Type": "redirect",
                        "RedirectConfig": {"StatusCode": "HTTP_301", "Protocol": "HTTP"},
                    }
                ],
                "Certificates": [{"CertificateArn": "arn:aws:acm:us-east-1:1:certificate/x"}],
            },
            id="https to http",
        ),
    ],
)
def test_rejects(validator, listener):
    assert list(validator.iter_errors(listener)) != []
