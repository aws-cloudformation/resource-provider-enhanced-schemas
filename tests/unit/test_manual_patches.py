"""Behavioural tests for individual manual patches."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import regex
from jsonschema import Draft7Validator, Draft202012Validator, ValidationError, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

EXTENSIONS_DIR = Path(__file__).parent.parent.parent / "schemas" / "patches" / "extensions"


def _regex_pattern(validator, pattern, instance, schema):
    # The stdlib re module rejects \p{...} classes; cfn-lint uses the regex module.
    if validator.is_type(instance, "string") and not regex.search(pattern, instance):
        yield ValidationError(f"{instance!r} does not match {pattern!r}")


RegexValidator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

# dependentRequired is a 2019-09 keyword that cfn-lint enforces; Draft 7 ignores it.
DependentRequiredValidator = validators.extend(
    Draft7Validator, {"dependentRequired": Draft202012Validator.VALIDATORS["dependentRequired"]}
)


def _load_manual(resource_dir: str) -> list[dict]:
    return json.loads((EXTENSIONS_DIR / resource_dir / "manual.json").read_text())


class TestLambdaFunctionConfigBlocks:
    """Log group names, environment variable names, runtime management mode, and VPC subnet
    and security group pairing on AWS::Lambda::Function."""

    BASE = {
        "type": "object",
        "properties": {
            "Environment": {"$ref": "#/definitions/Environment"},
            "LoggingConfig": {"$ref": "#/definitions/LoggingConfig"},
            "RuntimeManagementConfig": {"$ref": "#/definitions/RuntimeManagementConfig"},
            "VpcConfig": {"$ref": "#/definitions/VpcConfig"},
        },
        "definitions": {
            "Environment": {
                "type": "object",
                "properties": {
                    "Variables": {
                        "type": "object",
                        "additionalProperties": False,
                        "patternProperties": {"[a-zA-Z][a-zA-Z0-9_]+": {"type": "string"}},
                    }
                },
            },
            "LoggingConfig": {
                "type": "object",
                "properties": {
                    "LogGroup": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 512,
                        "pattern": "[\\.\\-_/#A-Za-z0-9]+",
                    }
                },
            },
            "RuntimeManagementConfig": {
                "type": "object",
                "properties": {
                    "RuntimeVersionArn": {"type": "string"},
                    "UpdateRuntimeOn": {
                        "type": "string",
                        "enum": ["Auto", "FunctionUpdate", "Manual"],
                    },
                },
                "required": ["UpdateRuntimeOn"],
            },
            "VpcConfig": {
                "type": "object",
                "properties": {
                    "Ipv6AllowedForDualStack": {"type": "boolean"},
                    "SecurityGroupIds": {"type": "array", "items": {"type": "string"}},
                    "SubnetIds": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
    }
    RUNTIME_VERSION = (
        "arn:aws:lambda:us-east-1::runtime:"
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    # Every case is a complete inline-code function, so it stays valid under the patches
    # that check Code, Handler and PackageType.
    FUNCTION = {
        "Role": "arn:aws:iam::123456789012:role/r",
        "Runtime": "python3.12",
        "Handler": "index.handler",
        "Code": {"ZipFile": "def handler(e, c):\n    return 0\n"},
    }

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_function")
        )
        return RegexValidator(translate_custom_keywords(patched))

    @pytest.mark.parametrize(
        "function",
        [
            {"Environment": {"Variables": {"MY_VAR": "v", "a1": "b", "LOG_LEVEL_2": "3"}}},
            {"LoggingConfig": {"LogGroup": "/aws/lambda/my-function"}},
            {"LoggingConfig": {"LogGroup": "my.group-1_/#x"}},
            {"LoggingConfig": {"LogGroup": "awsome/group"}},
            {"RuntimeManagementConfig": {"UpdateRuntimeOn": "Auto"}},
            {"RuntimeManagementConfig": {"UpdateRuntimeOn": "FunctionUpdate"}},
            {
                "RuntimeManagementConfig": {
                    "UpdateRuntimeOn": "Manual",
                    "RuntimeVersionArn": RUNTIME_VERSION,
                }
            },
            {"VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]}},
            {"VpcConfig": {"SubnetIds": [], "SecurityGroupIds": []}},
            {"VpcConfig": {}},
            {"VpcConfig": {"Ipv6AllowedForDualStack": False}},
        ],
    )
    def test_accepts(self, validator, function):
        assert list(validator.iter_errors({**self.FUNCTION, **function})) == []

    @pytest.mark.parametrize(
        "function",
        [
            # Map keys must satisfy constraint: [Member must satisfy regular expression
            # pattern: [a-zA-Z]([a-zA-Z0-9_])+]
            {"Environment": {"Variables": {"1ABC": "v"}}},
            {"Environment": {"Variables": {"_ABC": "v"}}},
            {"Environment": {"Variables": {"MY-VAR": "v"}}},
            # Member must satisfy regular expression pattern: [\.\-_/#A-Za-z0-9]+
            {"LoggingConfig": {"LogGroup": "my group!"}},
            {"LoggingConfig": {"LogGroup": "group:1"}},
            # Log groups starting with AWS/ are reserved for AWS.
            {"LoggingConfig": {"LogGroup": "aws/my-group"}},
            # Missing runtime version ARN. A runtime version ARN is required when
            # UpdateRuntimeVersionOn=Manual.
            {"RuntimeManagementConfig": {"UpdateRuntimeOn": "Manual"}},
            # Unexpected runtime version ARN when UpdateRuntimeVersionOn=Auto.
            {
                "RuntimeManagementConfig": {
                    "UpdateRuntimeOn": "Auto",
                    "RuntimeVersionArn": RUNTIME_VERSION,
                }
            },
            # SubnetIds and SecurityIds must coexist or be both empty list.
            {"VpcConfig": {"SubnetIds": [], "SecurityGroupIds": ["sg-1"]}},
            {"VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": []}},
            {"VpcConfig": {"SubnetIds": ["subnet-1"]}},
            {"VpcConfig": {"SecurityGroupIds": ["sg-1"]}},
        ],
    )
    def test_rejects(self, validator, function):
        assert list(validator.iter_errors({**self.FUNCTION, **function})) != []


class TestSqsQueueTags:
    # Tag definition as published in the AWS::SQS::Queue provider schema.
    BASE = {
        "definitions": {
            "Tag": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "Key": {"type": "string"},
                    "Value": {"type": "string"},
                },
                "required": ["Value", "Key"],
            }
        }
    }

    @pytest.fixture(scope="class")
    def tag_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_sqs_queue"))
        return RegexValidator(schema["definitions"]["Tag"])

    @pytest.mark.parametrize(
        "tag",
        [
            {"Key": "Description", "Value": "Placeholder queue - unused"},
            {"Key": "team:owner", "Value": "a.b_c/d=e+f-g@h"},
            {"Key": "Umgebung", "Value": "Größe 42 née"},
            {"Key": "Empty", "Value": ""},
            {"Key": "k" * 128, "Value": "v" * 256},
        ],
    )
    def test_accepts_valid_tags(self, tag_validator, tag):
        assert list(tag_validator.iter_errors(tag)) == []

    @pytest.mark.parametrize(
        "tag",
        [
            {"Key": "Description", "Value": "Placeholder queue (unused)"},
            {"Key": "Cost#Center", "Value": "x"},
            {"Key": "Description", "Value": "semi;colon"},
            {"Key": "Description", "Value": "Placeholder queue — unused"},
            {"Key": "Range", "Value": "1–2"},
            {"Key": "Cost—Center", "Value": "x"},
            {"Key": "", "Value": "x"},
            {"Key": "k" * 129, "Value": "x"},
            {"Key": "Description", "Value": "v" * 257},
        ],
    )
    def test_rejects_invalid_tags(self, tag_validator, tag):
        assert list(tag_validator.iter_errors(tag)) != []


class TestCodeBuildFleetTags:
    # CloudFormation enforces the registry patterns (unanchored Value, last character in
    # letters, digits and + , - . / : ; < = _). CodeBuild then allows only letters, digits,
    # spaces and _ . : / = + - @. The patches keep both: no ',' ';' '<' and nothing outside
    # the CodeBuild set anywhere, and the last Value character still in the registry set (#182).
    BASE = {
        "definitions": {
            "Tag": {
                "type": "object",
                "properties": {
                    "Key": {"type": "string", "pattern": "^(?!aws:)[a-zA-Z+-=._:/]+$"},
                    "Value": {"type": "string", "pattern": "[a-zA-Z+-=._:/]+$"},
                },
                "required": ["Value", "Key"],
            }
        }
    }

    @pytest.fixture(scope="class")
    def tag_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_codebuild_fleet"))
        return RegexValidator(schema["definitions"]["Tag"])

    @pytest.mark.parametrize(
        "tag",
        [
            {"Key": "owner", "Value": "has space"},
            {"Key": "team:owner", "Value": "_.:/=+-@ x"},
            {"Key": "a-b_c.d/e=f+g:1", "Value": "a@b"},
            {"Key": "lead", "Value": " lead"},
            {"Key": "unicode", "Value": "日本a"},
            {"Key": "accent", "Value": "éa"},
            {"Key": "digits", "Value": "123"},
        ],
    )
    def test_accepts_valid_tags(self, tag_validator, tag):
        assert list(tag_validator.iter_errors(tag)) == []

    @pytest.mark.parametrize(
        "tag",
        [
            {"Key": "owner", "Value": "a,b"},
            {"Key": "owner", "Value": "a;b"},
            {"Key": "owner", "Value": "a<b"},
            {"Key": "owner", "Value": "a~b"},
            {"Key": "owner", "Value": "trailing-bang!"},
            {"Key": "owner", "Value": "has space "},
            {"Key": "owner", "Value": "a@"},
            {"Key": "owner", "Value": "café"},
            {"Key": "owner", "Value": ""},
            {"Key": "a,b", "Value": "v"},
            {"Key": "a;b", "Value": "v"},
            {"Key": "a<b", "Value": "v"},
            {"Key": "team name", "Value": "v"},
            {"Key": "aws:owner", "Value": "v"},
        ],
    )
    def test_rejects_invalid_tags(self, tag_validator, tag):
        assert list(tag_validator.iter_errors(tag)) != []


class TestLambdaPermissionTokenUrlAuthAndPrincipal:
    """Event source token exclusions, the function URL auth type action, $LATEST and principal
    whitespace on AWS::Lambda::Permission."""

    BASE = {
        "type": "object",
        "properties": {
            "Action": {"type": "string"},
            "EventSourceToken": {"type": "string"},
            "FunctionName": {"type": "string"},
            "FunctionUrlAuthType": {"type": "string", "enum": ["AWS_IAM", "NONE"]},
            "Principal": {"type": "string", "pattern": "^.*$"},
            "SourceAccount": {"type": "string"},
            "SourceArn": {"type": "string"},
        },
        "required": ["FunctionName", "Action", "Principal"],
    }
    ALEXA = "alexa-connectedhome.amazon.com"

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_permission")
        )
        return RegexValidator(translate_custom_keywords(patched))

    @staticmethod
    def _perm(**props):
        return {
            "FunctionName": "fn",
            "Action": "lambda:InvokeFunction",
            "Principal": "s3.amazonaws.com",
            **props,
        }

    @pytest.mark.parametrize(
        "props",
        [
            {},
            {"SourceArn": "arn:aws:s3:::bucket", "SourceAccount": "123456789012"},
            {"Principal": ALEXA, "EventSourceToken": "amzn1.ask.skill.token"},
            {"Action": "lambda:InvokeFunctionUrl", "Principal": "*", "FunctionUrlAuthType": "NONE"},
            {
                "Action": "lambda:InvokeFunctionUrl",
                "Principal": "123456789012",
                "FunctionUrlAuthType": "AWS_IAM",
            },
            {"Action": "lambda:InvokeFunctionUrl", "Principal": "*"},
            # The service matches the action name case-insensitively.
            {"Action": "lambda:invokeFunctionUrl", "Principal": "*", "FunctionUrlAuthType": "NONE"},
            {"Action": "lambda:InvokeFunctionURL", "Principal": "*", "FunctionUrlAuthType": "NONE"},
            {"Action": "lambda:invokefunctionurl", "Principal": "*", "FunctionUrlAuthType": "NONE"},
            {"FunctionName": "fn:live"},
            {"FunctionName": "fn:1"},
            {"FunctionName": "arn:aws:lambda:us-east-1:123456789012:function:fn:live"},
            {"FunctionName": "fn:$LATEST.PUBLISHED"},
            {"Principal": "*"},
            {"Principal": "123456789012"},
            {"Principal": "arn:aws:iam::123456789012:root"},
        ],
    )
    def test_accepts(self, validator, props):
        assert list(validator.iter_errors(self._perm(**props))) == []

    @pytest.mark.parametrize(
        "props",
        [
            # Source account and source ARN should not be used together with event source token.
            {"Principal": ALEXA, "EventSourceToken": "tok", "SourceAccount": "123456789012"},
            {"Principal": ALEXA, "EventSourceToken": "tok", "SourceArn": "arn:aws:s3:::bucket"},
            # FunctionUrlAuthType is only supported for lambda:InvokeFunctionUrl action
            {"Principal": "*", "FunctionUrlAuthType": "NONE"},
            {"Principal": "*", "FunctionUrlAuthType": "AWS_IAM"},
            {"Action": "lambda:*", "Principal": "*", "FunctionUrlAuthType": "NONE"},
            {"Action": "*", "Principal": "*", "FunctionUrlAuthType": "NONE"},
            # We currently do not support adding policies for $LATEST.
            {"FunctionName": "fn:$LATEST"},
            {"FunctionName": "arn:aws:lambda:us-east-1:123456789012:function:fn:$LATEST"},
            # Member must satisfy regular expression pattern: [^\s]+
            {"Principal": "s3 .amazonaws.com"},
            {"Principal": " s3.amazonaws.com"},
        ],
    )
    def test_rejects(self, validator, props):
        assert list(validator.iter_errors(self._perm(**props))) != []


class TestServerlessFunctionAlarms:
    """DeploymentPreference.Alarms accepts a list of alarm names (#54)."""

    # DeploymentPreference.Alarms as published in the upstream SAM schema.
    BASE = {
        "properties": {"Arn": {"type": "string"}},
        "definitions": {
            "DeploymentPreference": {
                "type": "object",
                "properties": {
                    "Alarms": {
                        "anyOf": [
                            {"type": "object"},
                            {"type": "array", "items": {"type": "object"}},
                        ]
                    }
                },
            }
        },
    }

    def _alarms_schema(self):
        patched = apply_patches(self.BASE, _load_manual("aws_serverless_function"))
        return patched["definitions"]["DeploymentPreference"]["properties"]["Alarms"]

    def test_accepts_list_of_names(self):
        RegexValidator(self._alarms_schema()).validate(["MyService-High-5xx-Alarm"])

    def test_rejects_non_list_scalar(self):
        with pytest.raises(ValidationError):
            RegexValidator(self._alarms_schema()).validate("not-a-list")


PatternAndDependentRequiredUrlValidator = validators.extend(
    RegexValidator,
    {"dependentRequired": Draft202012Validator.VALIDATORS["dependentRequired"]},
)


class TestLambdaUrlCors:
    """CORS wildcard lists and origins on AWS::Lambda::Url."""

    _LIST = {"type": "array", "items": {"type": "string"}, "minItems": 1}
    BASE = {
        "type": "object",
        "properties": {
            "AuthType": {"type": "string", "enum": ["AWS_IAM", "NONE"]},
            "Cors": {"$ref": "#/definitions/Cors"},
            "Qualifier": {
                "type": "string",
                "maxLength": 128,
                "minLength": 1,
                "pattern": "((?!^[0-9]+$)([a-zA-Z0-9-_]+))",
            },
            "TargetFunctionArn": {
                "type": "string",
                "pattern": "^(arn:(aws[a-zA-Z-]*)?:lambda:)?([a-z]{2}((-gov)|(-iso(b?)))?-[a-z]+-\\d{1}:)?"
                "(\\d{12}:)?(function:)?([a-zA-Z0-9-_]+)(:((?!\\d+)[0-9a-zA-Z-_]+))?$",
            },
        },
        "required": ["TargetFunctionArn", "AuthType"],
        "definitions": {
            "AllowHeaders": _LIST,
            "AllowMethods": _LIST,
            "AllowOrigins": _LIST,
            "ExposeHeaders": _LIST,
            "Cors": {
                "type": "object",
                "properties": {
                    "AllowCredentials": {"type": "boolean"},
                    "AllowHeaders": {"$ref": "#/definitions/AllowHeaders"},
                    "AllowMethods": {"$ref": "#/definitions/AllowMethods"},
                    "AllowOrigins": {"$ref": "#/definitions/AllowOrigins"},
                    "ExposeHeaders": {"$ref": "#/definitions/ExposeHeaders"},
                    "MaxAge": {"type": "integer"},
                },
            },
        },
    }
    ARN = "arn:aws:lambda:us-east-1:123456789012:function:"
    ANY = {"AllowOrigins": ["*"]}

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_url"))
        return PatternAndDependentRequiredUrlValidator(translate_custom_keywords(patched))

    @staticmethod
    def _url(**props):
        return {"TargetFunctionArn": "fn", "AuthType": "AWS_IAM", **props}

    @pytest.mark.parametrize(
        "props",
        [
            {},
            {"Cors": {}},
            {"Cors": {"AllowOrigins": ["https://a.example.com"]}},
            {
                "Cors": {
                    "AllowMethods": ["*"],
                    "AllowOrigins": ["*"],
                    "AllowHeaders": ["*"],
                    "ExposeHeaders": ["*"],
                    "AllowCredentials": False,
                    "MaxAge": 0,
                }
            },
            # A repeated wildcard is accepted.
            {"Cors": {"AllowOrigins": ["*", "*"]}},
            {"Cors": {**ANY, "AllowMethods": ["*", "*"]}},
            {"Cors": {**ANY, "AllowHeaders": ["*", "*"]}},
            {"Cors": {**ANY, "ExposeHeaders": ["*", "*"]}},
            {"Cors": {**ANY, "AllowMethods": ["GET", "POST"]}},
            {"Cors": {"AllowOrigins": ["https://a.example.com", "https://b.example.com"]}},
            {"Qualifier": "live"},
            {"Qualifier": "prod-2_blue"},
            {"Qualifier": "v1"},
            # These fail with an internal error, which cfn-lint reports as warnings
            # (cfn-lint #5281 and #5282).
            {"Qualifier": "$LATEST"},
            {"TargetFunctionArn": "a" * 65},
            {"TargetFunctionArn": "a" * 64},
            {"TargetFunctionArn": ARN + "a" * 64},
            {"TargetFunctionArn": ARN + "fn:live"},
        ],
    )
    def test_accepts(self, validator, props):
        assert list(validator.iter_errors(self._url(**props))) == []

    @pytest.mark.parametrize(
        "props",
        [
            # You can't specify additional fields for AllowMethods because you already
            # specified the wildcard character (*). (the same for each list)
            {"Cors": {**ANY, "AllowMethods": ["*", "GET"]}},
            {"Cors": {**ANY, "AllowMethods": ["GET", "*"]}},
            {"Cors": {"AllowOrigins": ["*", "https://a.example.com"]}},
            {"Cors": {**ANY, "AllowHeaders": ["x-a", "*"]}},
            {"Cors": {**ANY, "ExposeHeaders": ["*", "x-a"]}},
            # You can't leave AllowOrigins as empty when Cors is enabled.
            {"Cors": {"AllowCredentials": False}},
            {"Cors": {"AllowHeaders": ["x-a"]}},
            {"Cors": {"AllowMethods": ["GET"]}},
            {"Cors": {"ExposeHeaders": ["x-a"]}},
            {"Cors": {"MaxAge": 0}},
            # Value '1' at 'qualifier' failed to satisfy constraint: Member must satisfy
            # regular expression pattern: ((?!^\d+$)^[0-9a-zA-Z-_]+$)
            {"Qualifier": "1"},
        ],
    )
    def test_rejects(self, validator, props):
        assert list(validator.iter_errors(self._url(**props))) != []


class TestServerlessApiUserPoolArn:
    """CognitoAuthorizer.UserPoolArn accepts a string or a list of strings (#103)."""

    # CognitoAuthorizer.UserPoolArn as published in the upstream SAM schema.
    BASE = {
        "definitions": {
            "CognitoAuthorizer": {
                "type": "object",
                "properties": {
                    "UserPoolArn": {"anyOf": [{"type": "object"}, {"type": "string"}]}
                },
            }
        },
    }

    @pytest.fixture(scope="class")
    def arn_validator(self):
        patched = apply_patches(self.BASE, _load_manual("aws_serverless_api"))
        return RegexValidator(
            patched["definitions"]["CognitoAuthorizer"]["properties"]["UserPoolArn"]
        )

    @pytest.mark.parametrize(
        "value",
        [
            "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_EXAMPLE",
            {"Fn::GetAtt": ["UserPool", "Arn"]},
            ["arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_EXAMPLE"],
        ],
    )
    def test_accepts_string_and_list(self, arn_validator, value):
        assert list(arn_validator.iter_errors(value)) == []

    @pytest.mark.parametrize("value", [5, [5], True])
    def test_rejects_bad_value(self, arn_validator, value):
        assert list(arn_validator.iter_errors(value)) != []


class TestLambdaEventInvokeConfigDestinations:
    """Destination services, S3 on success and FIFO targets on AWS::Lambda::EventInvokeConfig."""

    _DEST = {
        "type": "object",
        "properties": {
            "Destination": {
                "type": "string",
                "maxLength": 350,
                "minLength": 0,
                "pattern": "^$|arn:(aws[a-zA-Z0-9-]*):([a-zA-Z0-9\\-])+:([a-z]+(-[a-z]+)+-\\d{1})?"
                ":(\\d{12})?:(.*)",
            }
        },
        "required": ["Destination"],
    }
    BASE = {
        "type": "object",
        "properties": {
            "FunctionName": {"type": "string"},
            "Qualifier": {"type": "string"},
            "DestinationConfig": {"$ref": "#/definitions/DestinationConfig"},
        },
        "required": ["FunctionName", "Qualifier"],
        "definitions": {
            "DestinationConfig": {
                "type": "object",
                "properties": {
                    "OnFailure": {"$ref": "#/definitions/OnFailure"},
                    "OnSuccess": {"$ref": "#/definitions/OnSuccess"},
                },
            },
            "OnFailure": _DEST,
            "OnSuccess": _DEST,
        },
    }
    QUEUE = "arn:aws:sqs:us-east-1:123456789012:q"
    TOPIC = "arn:aws:sns:us-east-1:123456789012:t"
    FUNCTION = "arn:aws:lambda:us-east-1:123456789012:function:fn"
    BUS = "arn:aws:events:us-east-1:123456789012:event-bus/default"
    BUCKET = "arn:aws:s3:::my-bucket"

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_eventinvokeconfig")
        )
        return RegexValidator(translate_custom_keywords(patched))

    @staticmethod
    def _config(side, destination):
        return {
            "FunctionName": "fn",
            "Qualifier": "$LATEST",
            "DestinationConfig": {side: {"Destination": destination}},
        }

    @pytest.mark.parametrize(
        "side,destination",
        [
            ("OnFailure", QUEUE),
            ("OnFailure", TOPIC),
            ("OnFailure", FUNCTION),
            ("OnFailure", BUS),
            ("OnFailure", BUCKET),
            ("OnFailure", "arn:aws-cn:sqs:cn-north-1:123456789012:q"),
            ("OnFailure", "arn:aws:events:us-east-1:123456789012:event-bus/my.fifo"),
            ("OnFailure", "arn:aws:s3:::logs.fifo"),
            ("OnFailure", ""),
            ("OnSuccess", QUEUE),
            ("OnSuccess", TOPIC),
            ("OnSuccess", FUNCTION),
            ("OnSuccess", BUS),
            ("OnSuccess", ""),
        ],
    )
    def test_accepts(self, validator, side, destination):
        assert list(validator.iter_errors(self._config(side, destination))) == []

    @pytest.mark.parametrize(
        "side,destination",
        [
            # The provided destination config ... is invalid. (Kinesis stream)
            ("OnFailure", "arn:aws:kinesis:us-east-1:123456789012:stream/s"),
            ("OnSuccess", "arn:aws:kinesis:us-east-1:123456789012:stream/s"),
            ("OnFailure", "arn:aws:logs:us-east-1:123456789012:log-group:g"),
            # The provided destination config ... is invalid. (S3 bucket on success)
            ("OnSuccess", BUCKET),
            # The provided destination config ... is invalid. (FIFO queue)
            ("OnFailure", QUEUE + ".fifo"),
            ("OnSuccess", QUEUE + ".fifo"),
            # FIFO-type Amazon SNS topics aren't supported as a destination.
            ("OnFailure", TOPIC + ".fifo"),
            ("OnSuccess", TOPIC + ".fifo"),
        ],
    )
    def test_rejects(self, validator, side, destination):
        assert list(validator.iter_errors(self._config(side, destination))) != []


class TestIamManagedPolicyArns:
    """IAM normalizes the ARN account segment, so aws is case-insensitive (#85)."""

    # ManagedPolicyArns as published in the AWS::IAM::{Role,User,Group} schemas.
    BASE = {
        "properties": {
            "ManagedPolicyArns": {"type": "array", "items": {"type": "string"}}
        }
    }

    @pytest.fixture(scope="class", params=["aws_iam_role", "aws_iam_user", "aws_iam_group"])
    def arns_validator(self, request):
        schema = apply_patches(self.BASE, _load_manual(request.param))
        return RegexValidator(schema["properties"]["ManagedPolicyArns"])

    @pytest.mark.parametrize(
        "arn",
        [
            "arn:aws:iam::aws:policy/ReadOnlyAccess",
            "arn:aws:iam::Aws:policy/ReadOnlyAccess",
            "arn:aws:iam::AWS:policy/ReadOnlyAccess",
            "arn:aws:iam::aWs:policy/ReadOnlyAccess",
            "arn:aws-us-gov:iam::AWS:policy/ReadOnlyAccess",
            "arn:aws:iam::123456789012:policy/MyCustomPolicy",
            "arn:aws:iam::aws:policy/service-role/AmazonEC2RoleforSSM",
        ],
    )
    def test_accepts_valid_arns(self, arns_validator, arn):
        assert list(arns_validator.iter_errors([arn])) == []

    @pytest.mark.parametrize(
        "arn",
        [
            "arn:aws:iam::AWSX:policy/ReadOnlyAccess",
            "arn:aws:iam::12345:policy/ReadOnlyAccess",
            "arn:aws:iam::aws:policy/",
            "arn:aws:iam::aws:role/ReadOnlyAccess",
        ],
    )
    def test_rejects_invalid_arns(self, arns_validator, arn):
        assert list(arns_validator.iter_errors([arn])) != []


class TestBlockDeviceMappingKeys:
    """EC2 accepts several of Ebs/VirtualName/NoDevice, Auto Scaling exactly one (#83)."""

    # BlockDeviceMapping as published, with NoDevice left untyped: it is an object on
    # Instance, a string on LaunchTemplate/SpotFleet and a boolean on LaunchConfiguration,
    # and these cases exercise the presence keyword rather than NoDevice's type.
    BASE = {
        "definitions": {
            "BlockDeviceMapping": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "DeviceName": {"type": "string"},
                    "Ebs": {"type": "object"},
                    "NoDevice": {},
                    "VirtualName": {"type": "string"},
                },
            }
        }
    }

    def _validator(self, resource_dir: str):
        schema = apply_patches(self.BASE, _load_manual(resource_dir))
        standard = translate_custom_keywords(schema)
        return RegexValidator(standard["definitions"]["BlockDeviceMapping"])

    AT_LEAST_ONE = ["aws_ec2_instance", "aws_ec2_launchtemplate", "aws_ec2_spotfleet"]

    @pytest.mark.parametrize("resource_dir", AT_LEAST_ONE)
    @pytest.mark.parametrize(
        "mapping",
        [
            {"DeviceName": "/dev/sdh", "Ebs": {"VolumeSize": 8}},
            {"DeviceName": "/dev/sdh", "VirtualName": "ephemeral0"},
            {"DeviceName": "/dev/sdh", "NoDevice": ""},
            {"DeviceName": "/dev/sdh", "Ebs": {"VolumeSize": 8}, "VirtualName": "ephemeral0"},
            {"DeviceName": "/dev/sdh", "Ebs": {"VolumeSize": 8}, "NoDevice": ""},
            {"DeviceName": "/dev/sdh", "VirtualName": "ephemeral0", "NoDevice": ""},
            {
                "DeviceName": "/dev/sdh",
                "Ebs": {"VolumeSize": 8},
                "VirtualName": "ephemeral0",
                "NoDevice": "",
            },
        ],
    )
    def test_ec2_accepts_any_combination(self, resource_dir, mapping):
        assert list(self._validator(resource_dir).iter_errors(mapping)) == []

    @pytest.mark.parametrize("resource_dir", AT_LEAST_ONE)
    def test_ec2_rejects_none_present(self, resource_dir):
        assert list(self._validator(resource_dir).iter_errors({"DeviceName": "/dev/sdh"})) != []

    @pytest.mark.parametrize(
        "mapping",
        [
            {"DeviceName": "/dev/sdh", "Ebs": {"VolumeSize": 8}},
            {"DeviceName": "/dev/sdh", "VirtualName": "ephemeral0"},
            {"DeviceName": "/dev/sdh", "NoDevice": True},
        ],
    )
    def test_autoscaling_accepts_exactly_one(self, mapping):
        validator = self._validator("aws_autoscaling_launchconfiguration")
        assert list(validator.iter_errors(mapping)) == []

    @pytest.mark.parametrize(
        "mapping",
        [
            {"DeviceName": "/dev/sdh"},
            {"DeviceName": "/dev/sdh", "Ebs": {"VolumeSize": 8}, "VirtualName": "ephemeral0"},
            {"DeviceName": "/dev/sdh", "Ebs": {"VolumeSize": 8}, "NoDevice": True},
            # Auto Scaling rejects on the key being present, not on its value.
            {"DeviceName": "/dev/sdh", "Ebs": {"VolumeSize": 8}, "NoDevice": False},
            {"DeviceName": "/dev/sdh", "VirtualName": "ephemeral0", "NoDevice": True},
            {
                "DeviceName": "/dev/sdh",
                "Ebs": {"VolumeSize": 8},
                "VirtualName": "ephemeral0",
                "NoDevice": True,
            },
        ],
    )
    def test_autoscaling_rejects_combinations(self, mapping):
        validator = self._validator("aws_autoscaling_launchconfiguration")
        assert list(validator.iter_errors(mapping)) != []


class TestCognitoUserPoolClientExplicitAuthFlows:
    """ExplicitAuthFlows accepts both Cognito token-exchange modes."""

    BASE = {
        "properties": {
            "ExplicitAuthFlows": {
                "type": "array",
                "items": {"type": "string"},
            }
        }
    }

    @pytest.fixture(scope="class")
    def explicit_auth_flows_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_cognito_userpoolclient"))
        return RegexValidator(schema["properties"]["ExplicitAuthFlows"])

    @pytest.mark.parametrize(
        "flow",
        [
            "ALLOW_TOKEN_EXCHANGE_DELEGATION",
            "ALLOW_TOKEN_EXCHANGE_IMPERSONATION",
        ],
    )
    def test_accepts_token_exchange_flow(self, explicit_auth_flows_validator, flow):
        assert list(explicit_auth_flows_validator.iter_errors([flow])) == []

    def test_rejects_unknown_token_exchange_flow(self, explicit_auth_flows_validator):
        assert list(explicit_auth_flows_validator.iter_errors(["ALLOW_TOKEN_EXCHANGE_UNKNOWN"])) != []


class TestDlmCreateRuleInterval:
    """CreateRule.Interval is an enumerated set, and only without a CronExpression (#84)."""

    # CreateRule as published in the AWS::DLM::LifecyclePolicy provider schema.
    BASE = {
        "definitions": {
            "CreateRule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "CronExpression": {"type": "string"},
                    "Interval": {"type": "integer"},
                    "IntervalUnit": {"type": "string"},
                    "Location": {"type": "string"},
                },
            }
        }
    }

    @pytest.fixture(scope="class")
    def create_rule_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_dlm_lifecyclepolicy"))
        return RegexValidator(schema["definitions"]["CreateRule"])

    @pytest.mark.parametrize(
        "create_rule",
        [
            {"Interval": 1, "IntervalUnit": "HOURS"},
            {"Interval": 24, "IntervalUnit": "HOURS"},
            {"IntervalUnit": "HOURS"},
            # Not validated by DLM when a cron expression drives the schedule.
            {"Interval": 0, "CronExpression": "cron(0 12 * * ? *)"},
            {"Interval": 5, "CronExpression": "cron(0 12 * * ? *)"},
        ],
    )
    def test_accepts(self, create_rule_validator, create_rule):
        assert list(create_rule_validator.iter_errors(create_rule)) == []

    @pytest.mark.parametrize(
        "create_rule",
        [
            {"Interval": 0, "IntervalUnit": "HOURS"},
            {"Interval": 5, "IntervalUnit": "HOURS"},
            {"Interval": 25, "IntervalUnit": "HOURS"},
        ],
    )
    def test_rejects(self, create_rule_validator, create_rule):
        assert list(create_rule_validator.iter_errors(create_rule)) != []


class TestBatchComputeEnvironmentServiceRole:
    """An UNMANAGED compute environment needs a non-empty ServiceRole (#114)."""

    # The properties of AWS::Batch::ComputeEnvironment that the manual patch touches.
    BASE = {
        "properties": {
            "Type": {"type": "string"},
            "ServiceRole": {"type": "string"},
        },
        "definitions": {
            "ComputeResources": {
                "type": "object",
                "properties": {"AllocationStrategy": {"type": "string"}},
            }
        },
    }

    @pytest.fixture(scope="class")
    def validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_batch_computeenvironment"))
        return Draft7Validator(translate_custom_keywords(schema))

    @pytest.mark.parametrize(
        "properties",
        [
            # MANAGED: the conditional does not fire; the format patch accepts "".
            {"Type": "MANAGED", "ServiceRole": ""},
            {"Type": "managed", "ServiceRole": ""},
            {"Type": "MANAGED"},
            {"Type": "UNMANAGED", "ServiceRole": "BatchServiceRole"},
            # Type absent: the base schema's required reports it, not this patch.
            {"ServiceRole": ""},
        ],
    )
    def test_accepts(self, validator, properties):
        assert list(validator.iter_errors(properties)) == []

    @pytest.mark.parametrize(
        "properties",
        [
            {"Type": "UNMANAGED", "ServiceRole": ""},
            {"Type": "unmanaged", "ServiceRole": ""},
            {"Type": "UNMANAGED"},
        ],
    )
    def test_rejects(self, validator, properties):
        assert list(validator.iter_errors(properties)) != []


class TestCodeBuildProjectEnums:
    """Source/Artifacts take the lowercase form of every value, Environment only aliases (#82)."""

    # The enum-bearing properties and Name as published in the AWS::CodeBuild::Project
    # provider schema, where each is an unconstrained string.
    BASE = {
        "properties": {"Name": {"type": "string"}},
        "definitions": {
            "Source": {"properties": {"Type": {"type": "string"}}},
            "Artifacts": {
                "properties": {
                    "Packaging": {"type": "string"},
                    "Type": {"type": "string"},
                }
            },
            "Environment": {
                "properties": {
                    "ComputeType": {"type": "string"},
                    "Type": {"type": "string"},
                }
            },
        },
    }

    ARN = "arn:aws:codebuild:us-east-1:123456789012:project/"

    @pytest.fixture(scope="class")
    def validator_for(self):
        schema = apply_patches(self.BASE, _load_manual("aws_codebuild_project"))

        def _validator(definition, prop):
            parent = schema["definitions"][definition] if definition else schema
            return RegexValidator(parent["properties"][prop])

        return _validator

    @pytest.mark.parametrize(
        "definition,prop,value",
        [
            ("Source", "Type", "BITBUCKET"),
            ("Source", "Type", "CODECOMMIT"),
            ("Source", "Type", "CODEPIPELINE"),
            ("Source", "Type", "GITHUB"),
            ("Source", "Type", "GITHUB_ENTERPRISE"),
            ("Source", "Type", "GITLAB"),
            ("Source", "Type", "GITLAB_SELF_MANAGED"),
            ("Source", "Type", "NO_SOURCE"),
            ("Source", "Type", "S3"),
            ("Source", "Type", "bitbucket"),
            ("Source", "Type", "codecommit"),
            ("Source", "Type", "codepipeline"),
            ("Source", "Type", "github"),
            ("Source", "Type", "github_enterprise"),
            ("Source", "Type", "gitlab"),
            ("Source", "Type", "gitlab_self_managed"),
            ("Source", "Type", "no_source"),
            ("Source", "Type", "s3"),
            ("Artifacts", "Type", "CODEPIPELINE"),
            ("Artifacts", "Type", "NO_ARTIFACTS"),
            ("Artifacts", "Type", "S3"),
            ("Artifacts", "Type", "codepipeline"),
            ("Artifacts", "Type", "no_artifacts"),
            ("Artifacts", "Type", "s3"),
            ("Artifacts", "Packaging", "NONE"),
            ("Artifacts", "Packaging", "ZIP"),
            ("Artifacts", "Packaging", "none"),
            ("Artifacts", "Packaging", "zip"),
            ("Environment", "Type", "ARM_CONTAINER"),
            ("Environment", "Type", "LINUX_CONTAINER"),
            ("Environment", "Type", "WINDOWS_SERVER_2022_CONTAINER"),
            ("Environment", "Type", "MAC_ARM"),
            ("Environment", "Type", "linuxContainer"),
            ("Environment", "Type", "container"),
            ("Environment", "ComputeType", "BUILD_GENERAL1_SMALL"),
            ("Environment", "ComputeType", "BUILD_LAMBDA_1GB"),
            ("Environment", "ComputeType", "CUSTOM_INSTANCE_TYPE"),
            ("Environment", "ComputeType", "ATTRIBUTE_BASED_COMPUTE"),
            ("Environment", "ComputeType", "small"),
            ("Environment", "ComputeType", "medium"),
            ("Environment", "ComputeType", "large"),
            ("Environment", "ComputeType", "xlarge"),
            ("Environment", "ComputeType", "twoxlarge"),
        ],
    )
    def test_accepts_enum_values(self, validator_for, definition, prop, value):
        assert list(validator_for(definition, prop).iter_errors(value)) == []

    @pytest.mark.parametrize(
        "definition,prop,value",
        [
            ("Source", "Type", "Codepipeline"),
            ("Source", "Type", "AZURE_DEV_OPS"),
            ("Source", "Type", "azure_dev_ops"),
            ("Artifacts", "Type", "noArtifacts"),
            ("Artifacts", "Packaging", "Zip"),
            # Environment rejects the lowercase form of its own canonical values.
            ("Environment", "Type", "armContainer"),
            ("Environment", "Type", "linux_container"),
            ("Environment", "Type", "linuxcontainer"),
            ("Environment", "Type", "LINUXCONTAINER"),
            ("Environment", "Type", "CONTAINER"),
            ("Environment", "Type", "Container"),
            ("Environment", "ComputeType", "2xlarge"),
            ("Environment", "ComputeType", "SMALL"),
            ("Environment", "ComputeType", "Small"),
            ("Environment", "ComputeType", "TWOXLARGE"),
            ("Environment", "ComputeType", "build_general1_small"),
            ("Environment", "ComputeType", "build_lambda_1gb"),
        ],
    )
    def test_rejects_enum_values(self, validator_for, definition, prop, value):
        assert list(validator_for(definition, prop).iter_errors(value)) != []

    @pytest.mark.parametrize(
        "name",
        [
            "MyProject",
            ARN + "MyProject",
            "arn:aws-us-gov:codebuild:us-gov-west-1:123456789012:project/P1",
            "arn:aws-cn:codebuild:cn-north-1:123456789012:project/P1",
            ARN + "P" * 150,
        ],
    )
    def test_accepts_name(self, validator_for, name):
        assert list(validator_for(None, "Name").iter_errors(name)) == []

    @pytest.mark.parametrize(
        "name",
        [
            "arn:aws:codebuild:us-east-1:12345:project/Short",
            "arn:aws:s3:::my-bucket",
            "arn:aws:codebuild:us-east-1:123456789012:build/P",
            "arn:azure:codebuild:us-east-1:123456789012:project/P",
            "arn:aws:codebuild:US-EAST-1:123456789012:project/P1",
            "notarn:aws:codebuild:us-east-1:123456789012:project/P",
            ARN + "x",
            ARN + "P" * 151,
            "x",
            "my_project!",
        ],
    )
    def test_rejects_name(self, validator_for, name):
        assert list(validator_for(None, "Name").iter_errors(name)) != []


class TestDynamoDbGlobalTableLocalSecondaryIndexes:
    """An empty LocalSecondaryIndexes list does not require a range key (#105)."""

    # The properties the allOf reads, as published in the AWS::DynamoDB::GlobalTable
    # provider schema, plus the SSESpecification the other manual patch targets.
    BASE = {
        "type": "object",
        "properties": {
            "AttributeDefinitions": {"type": "array", "minItems": 1},
            "KeySchema": {"type": "array", "minItems": 1, "maxItems": 2},
            "LocalSecondaryIndexes": {"type": "array"},
        },
        "definitions": {
            "SSESpecification": {
                "type": "object",
                "properties": {"SSEType": {"type": "string"}},
            }
        },
    }
    HASH_ONLY = {
        "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
    }
    HASH_RANGE = {
        "AttributeDefinitions": [
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        "KeySchema": [
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    }
    INDEX = {"IndexName": "lsi"}

    @pytest.fixture(scope="class")
    def validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_dynamodb_globaltable"))
        return RegexValidator(schema)

    @pytest.mark.parametrize(
        "table",
        [
            HASH_ONLY,
            {**HASH_ONLY, "LocalSecondaryIndexes": []},
            {**HASH_RANGE, "LocalSecondaryIndexes": [INDEX]},
        ],
    )
    def test_accepts(self, validator, table):
        assert list(validator.iter_errors(table)) == []

    def test_rejects_index_on_hash_only_key(self, validator):
        table = {**self.HASH_ONLY, "LocalSecondaryIndexes": [self.INDEX]}
        assert list(validator.iter_errors(table)) != []


class TestS3BucketDefaultRetentionDaysYears:
    """An Object Lock DefaultRetention takes Days or Years, not both."""

    BASE = {
        "definitions": {
            "DefaultRetention": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "Days": {"type": "integer"},
                    "Mode": {"type": "string"},
                    "Years": {"type": "integer"},
                },
            }
        }
    }

    @pytest.fixture
    def retention_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(translate_custom_keywords(schema["definitions"]["DefaultRetention"]))

    @pytest.mark.parametrize(
        "retention",
        [{"Mode": "GOVERNANCE", "Days": 30}, {"Mode": "GOVERNANCE", "Years": 1}],
    )
    def test_accepts(self, retention_validator, retention):
        assert list(retention_validator.iter_errors(retention)) == []

    def test_rejects_days_and_years(self, retention_validator):
        retention = {"Mode": "GOVERNANCE", "Days": 30, "Years": 1}
        assert list(retention_validator.iter_errors(retention)) != []


class TestS3BucketReplicationTimeMinutes:
    """Replication Time Control accepts only 15 minutes."""

    BASE = {
        "definitions": {
            "ReplicationTimeValue": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"Minutes": {"type": "integer"}},
                "required": ["Minutes"],
            }
        }
    }

    @pytest.fixture
    def time_value_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(schema["definitions"]["ReplicationTimeValue"])

    def test_accepts_15(self, time_value_validator):
        assert list(time_value_validator.iter_errors({"Minutes": 15})) == []

    @pytest.mark.parametrize("minutes", [1, 14, 16, 60])
    def test_rejects_other_values(self, time_value_validator, minutes):
        assert list(time_value_validator.iter_errors({"Minutes": minutes})) != []


class TestS3BucketReplicationTimeAndMetrics:
    """ReplicationTime needs Metrics; Metrics alone (replication metrics without RTC) is valid."""

    BASE = {
        "definitions": {
            "ReplicationDestination": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "AccessControlTranslation": {"type": "object"},
                    "Account": {"type": "string"},
                    "Bucket": {"type": "string"},
                    "Metrics": {"type": "object"},
                    "ReplicationTime": {"type": "object"},
                },
                "required": ["Bucket"],
            }
        }
    }

    BUCKET = "arn:aws:s3:::destination-bucket"

    @pytest.fixture
    def destination_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return DependentRequiredValidator(schema["definitions"]["ReplicationDestination"])

    def test_accepts_both(self, destination_validator):
        destination = {"Bucket": self.BUCKET, "ReplicationTime": {}, "Metrics": {}}
        assert list(destination_validator.iter_errors(destination)) == []

    def test_accepts_neither(self, destination_validator):
        assert list(destination_validator.iter_errors({"Bucket": self.BUCKET})) == []

    def test_accepts_metrics_without_replication_time(self, destination_validator):
        destination = {"Bucket": self.BUCKET, "Metrics": {"Status": "Enabled"}}
        assert list(destination_validator.iter_errors(destination)) == []

    def test_rejects_replication_time_without_metrics(self, destination_validator):
        destination = {"Bucket": self.BUCKET, "ReplicationTime": {}}
        assert list(destination_validator.iter_errors(destination)) != []


class TestS3BucketReplicationMetricsEventThreshold:
    """Metrics.EventThreshold needs ReplicationTime (S3 RTC)."""

    BASE = TestS3BucketReplicationTimeAndMetrics.BASE
    BUCKET = "arn:aws:s3:::destination-bucket"
    THRESHOLD = {"Status": "Enabled", "EventThreshold": {"Minutes": 15}}

    @pytest.fixture
    def destination_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return DependentRequiredValidator(schema["definitions"]["ReplicationDestination"])

    def test_accepts_event_threshold_with_replication_time(self, destination_validator):
        destination = {
            "Bucket": self.BUCKET,
            "Metrics": self.THRESHOLD,
            "ReplicationTime": {"Status": "Enabled", "Time": {"Minutes": 15}},
        }
        assert list(destination_validator.iter_errors(destination)) == []

    def test_rejects_event_threshold_without_replication_time(self, destination_validator):
        destination = {"Bucket": self.BUCKET, "Metrics": self.THRESHOLD}
        assert list(destination_validator.iter_errors(destination)) != []


class TestS3BucketReplicationAccessControlTranslation:
    """AccessControlTranslation needs the destination Account."""

    BASE = {
        "definitions": {
            "ReplicationDestination": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "AccessControlTranslation": {"type": "object"},
                    "Account": {"type": "string"},
                    "Bucket": {"type": "string"},
                    "Metrics": {"type": "object"},
                    "ReplicationTime": {"type": "object"},
                },
                "required": ["Bucket"],
            }
        }
    }

    BUCKET = "arn:aws:s3:::destination-bucket"

    @pytest.fixture
    def destination_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return DependentRequiredValidator(schema["definitions"]["ReplicationDestination"])

    def test_accepts_with_account(self, destination_validator):
        destination = {
            "Bucket": self.BUCKET,
            "Account": "123456789012",
            "AccessControlTranslation": {},
        }
        assert list(destination_validator.iter_errors(destination)) == []

    def test_rejects_without_account(self, destination_validator):
        destination = {"Bucket": self.BUCKET, "AccessControlTranslation": {}}
        assert list(destination_validator.iter_errors(destination)) != []


class TestS3BucketReplicationRulePrefixFilter:
    """A replication rule uses the V1 Prefix or the V2 Filter, not both."""

    BASE = {
        "definitions": {
            "ReplicationRule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "DeleteMarkerReplication": {"type": "object"},
                    "Filter": {"type": "object"},
                    "Prefix": {"type": "string"},
                    "Priority": {"type": "integer"},
                    "Status": {"type": "string"},
                },
            }
        }
    }

    @pytest.fixture
    def rule_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(translate_custom_keywords(schema["definitions"]["ReplicationRule"]))

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "Prefix": "logs/"},
            {
                "Status": "Enabled",
                "Filter": {"Prefix": "logs/"},
                "Priority": 1,
                "DeleteMarkerReplication": {"Status": "Disabled"},
            },
        ],
    )
    def test_accepts(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) == []

    def test_rejects_prefix_with_filter(self, rule_validator):
        rule = {
            "Status": "Enabled",
            "Prefix": "logs/",
            "Filter": {"Prefix": "logs/"},
            "Priority": 1,
            "DeleteMarkerReplication": {"Status": "Disabled"},
        }
        assert list(rule_validator.iter_errors(rule)) != []


class TestS3BucketReplicationRuleDeleteMarkerReplication:
    """A V2 rule with a Filter needs DeleteMarkerReplication, Disabled for tag-based filters."""

    BASE = {
        "definitions": {
            "ReplicationRule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "DeleteMarkerReplication": {"type": "object"},
                    "Filter": {"type": "object"},
                    "Prefix": {"type": "string"},
                    "Priority": {"type": "integer"},
                    "Status": {"type": "string"},
                },
            }
        }
    }

    TAG = {"Key": "k", "Value": "v"}

    @pytest.fixture
    def rule_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return DependentRequiredValidator(
            translate_custom_keywords(schema["definitions"]["ReplicationRule"])
        )

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "Prefix": "logs/"},
            {
                "Status": "Enabled",
                "Priority": 1,
                "Filter": {},
                "DeleteMarkerReplication": {"Status": "Enabled"},
            },
            {
                "Status": "Enabled",
                "Priority": 1,
                "Filter": {"Prefix": "logs/"},
                "DeleteMarkerReplication": {"Status": "Enabled"},
            },
            {
                "Status": "Enabled",
                "Priority": 1,
                "Filter": {"TagFilter": TAG},
                "DeleteMarkerReplication": {"Status": "Disabled"},
            },
            {
                "Status": "Enabled",
                "Priority": 1,
                "Filter": {"And": {"Prefix": "logs/", "TagFilters": [TAG]}},
                "DeleteMarkerReplication": {"Status": "Disabled"},
            },
            {
                "Status": "Enabled",
                "Priority": 1,
                "Filter": {"And": {"Prefix": "logs/", "TagFilters": []}},
                "DeleteMarkerReplication": {"Status": "Enabled"},
            },
        ],
    )
    def test_accepts(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) == []

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "Filter": {"Prefix": "logs/"}},
            {"Status": "Enabled", "Filter": {}},
            {
                "Status": "Enabled",
                "Filter": {"TagFilter": TAG},
                "DeleteMarkerReplication": {"Status": "Enabled"},
            },
            {
                "Status": "Enabled",
                "Filter": {"And": {"TagFilters": [TAG]}},
                "DeleteMarkerReplication": {"Status": "Enabled"},
            },
        ],
    )
    def test_rejects(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) != []


class TestS3BucketVersioningForReplicationAndObjectLock:
    """Replication needs versioning Enabled; Object Lock needs versioning and cannot suspend it."""

    BASE = {
        "type": "object",
        "properties": {
            "ObjectLockConfiguration": {"type": "object"},
            "ObjectLockEnabled": {"type": "boolean"},
            "ReplicationConfiguration": {"type": "object"},
            "VersioningConfiguration": {"type": "object"},
        },
    }

    ENABLED = {"Status": "Enabled"}
    SUSPENDED = {"Status": "Suspended"}
    REPLICATION = {"Role": "arn:aws:iam::123456789012:role/r", "Rules": []}
    LOCK = {"ObjectLockEnabled": "Enabled"}

    @pytest.fixture
    def bucket_validator(self):
        schema = apply_patches(json.loads(json.dumps(self.BASE)), _load_manual("aws_s3_bucket"))
        schema.pop("definitions", None)
        return Draft7Validator(translate_custom_keywords(schema))

    @pytest.mark.parametrize(
        "bucket",
        [
            {},
            {"VersioningConfiguration": SUSPENDED},
            {"VersioningConfiguration": ENABLED, "ReplicationConfiguration": REPLICATION},
            {"VersioningConfiguration": ENABLED, "ObjectLockConfiguration": LOCK},
            {"ObjectLockEnabled": True, "ObjectLockConfiguration": LOCK},
            {"ObjectLockEnabled": True, "VersioningConfiguration": ENABLED},
            {"ObjectLockEnabled": False, "VersioningConfiguration": SUSPENDED},
        ],
    )
    def test_accepts(self, bucket_validator, bucket):
        assert list(bucket_validator.iter_errors(bucket)) == []

    @pytest.mark.parametrize(
        "bucket",
        [
            {"ReplicationConfiguration": REPLICATION},
            {"VersioningConfiguration": SUSPENDED, "ReplicationConfiguration": REPLICATION},
            {"ObjectLockConfiguration": LOCK},
            {"ObjectLockConfiguration": LOCK, "VersioningConfiguration": SUSPENDED},
            {"ObjectLockEnabled": True, "VersioningConfiguration": SUSPENDED},
        ],
    )
    def test_rejects(self, bucket_validator, bucket):
        assert list(bucket_validator.iter_errors(bucket)) != []


class TestS3BucketReplicationRuleKmsAndDestination:
    """A rule needs Priority with a Filter, a replica key for SSE-KMS objects, and a bucket ARN."""

    BASE = {
        "definitions": {
            "ReplicationDestination": {
                "type": "object",
                "properties": {
                    "Bucket": {"type": "string"},
                    "EncryptionConfiguration": {"type": "object"},
                },
                "required": ["Bucket"],
            },
            "ReplicationRule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "DeleteMarkerReplication": {"type": "object"},
                    "Destination": {"$ref": "#/definitions/ReplicationDestination"},
                    "Filter": {"type": "object"},
                    "Prefix": {"type": "string"},
                    "Priority": {"type": "integer"},
                    "SourceSelectionCriteria": {"type": "object"},
                    "Status": {"type": "string"},
                },
                "required": ["Destination", "Status"],
            },
        }
    }

    DEST = {"Bucket": "arn:aws:s3:::dest-bucket"}
    KEY = {"ReplicaKmsKeyID": "arn:aws:kms:us-east-1:123456789012:key/1234abcd"}
    SSE_KMS = {"SseKmsEncryptedObjects": {"Status": "Enabled"}}
    V2 = {"Filter": {"Prefix": "logs/"}, "DeleteMarkerReplication": {"Status": "Disabled"}}

    @pytest.fixture
    def rule_validator(self):
        schema = apply_patches(json.loads(json.dumps(self.BASE)), _load_manual("aws_s3_bucket"))
        schema = translate_custom_keywords(schema)
        rule = {**schema["definitions"]["ReplicationRule"], "definitions": schema["definitions"]}
        return validators.extend(
            RegexValidator,
            {"dependentRequired": Draft202012Validator.VALIDATORS["dependentRequired"]},
        )(rule)

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "Prefix": "", "Destination": DEST},
            {"Status": "Enabled", "Priority": 1, **V2, "Destination": DEST},
            {
                "Status": "Enabled",
                "Prefix": "",
                "Destination": {"Bucket": "arn:aws-cn:s3:::dest-bucket"},
            },
            {
                "Status": "Enabled",
                "Priority": 1,
                **V2,
                "Destination": {**DEST, "EncryptionConfiguration": KEY},
                "SourceSelectionCriteria": SSE_KMS,
            },
            {
                "Status": "Enabled",
                "Priority": 1,
                **V2,
                "Destination": DEST,
                "SourceSelectionCriteria": {"SseKmsEncryptedObjects": {"Status": "Disabled"}},
            },
        ],
    )
    def test_accepts(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) == []

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", **V2, "Destination": DEST},
            {
                "Status": "Enabled",
                "Priority": 1,
                **V2,
                "Destination": DEST,
                "SourceSelectionCriteria": SSE_KMS,
            },
            {"Status": "Enabled", "Prefix": "", "Destination": {"Bucket": "dest-bucket"}},
        ],
    )
    def test_rejects(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) != []


class TestS3BucketLifecycleTransitionSingularPlural:
    """A lifecycle rule uses Transition or Transitions, and NoncurrentVersionTransition or NoncurrentVersionTransitions, not both of a pair."""

    BASE = {
        "definitions": {
            "Rule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "AbortIncompleteMultipartUpload": {"type": "object"},
                    "ExpirationDate": {"type": "string"},
                    "ExpirationInDays": {"type": "integer"},
                    "ExpiredObjectDeleteMarker": {"type": "boolean"},
                    "ObjectSizeGreaterThan": {"type": "string"},
                    "ObjectSizeLessThan": {"type": "string"},
                    "Status": {"type": "string"},
                    "Transition": {"type": "object"},
                    "Transitions": {"type": "array", "items": {"type": "object"}},
                    "NoncurrentVersionTransition": {"type": "object"},
                    "NoncurrentVersionTransitions": {
                        "type": "array",
                        "items": {"type": "object"},
                    },
                    "TagFilters": {"type": "array", "items": {"type": "object"}},
                },
                "required": ["Status"],
            }
        }
    }

    @pytest.fixture
    def rule_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(translate_custom_keywords(schema["definitions"]["Rule"]))

    TRANSITION = {"StorageClass": "GLACIER", "TransitionInDays": 30}

    @pytest.mark.parametrize("key", ["Transition", "Transitions"])
    def test_accepts_one(self, rule_validator, key):
        value = self.TRANSITION if key == "Transition" else [self.TRANSITION]
        assert list(rule_validator.iter_errors({"Status": "Enabled", key: value})) == []

    def test_accepts_empty_transitions_beside_transition(self, rule_validator):
        rule = {"Status": "Enabled", "Transition": self.TRANSITION, "Transitions": []}
        assert list(rule_validator.iter_errors(rule)) == []

    def test_rejects_both(self, rule_validator):
        rule = {
            "Status": "Enabled",
            "Transition": self.TRANSITION,
            "Transitions": [self.TRANSITION],
        }
        assert list(rule_validator.iter_errors(rule)) != []

    NONCURRENT_TRANSITION = {"StorageClass": "GLACIER", "TransitionInDays": 30}

    @pytest.mark.parametrize("key", ["NoncurrentVersionTransition", "NoncurrentVersionTransitions"])
    def test_accepts_one_noncurrent(self, rule_validator, key):
        value = (
            self.NONCURRENT_TRANSITION
            if key == "NoncurrentVersionTransition"
            else [self.NONCURRENT_TRANSITION]
        )
        assert list(rule_validator.iter_errors({"Status": "Enabled", key: value})) == []

    def test_accepts_current_and_noncurrent_forms_together(self, rule_validator):
        rule = {
            "Status": "Enabled",
            "Transition": self.TRANSITION,
            "NoncurrentVersionTransitions": [self.NONCURRENT_TRANSITION],
        }
        assert list(rule_validator.iter_errors(rule)) == []

    def test_rejects_both_noncurrent(self, rule_validator):
        rule = {
            "Status": "Enabled",
            "NoncurrentVersionTransition": self.NONCURRENT_TRANSITION,
            "NoncurrentVersionTransitions": [self.NONCURRENT_TRANSITION],
        }
        assert list(rule_validator.iter_errors(rule)) != []


class TestS3BucketLifecycleExpiredObjectDeleteMarker:
    """ExpiredObjectDeleteMarker: true cannot be combined with ExpirationInDays, ExpirationDate or TagFilters."""

    BASE = {
        "definitions": {
            "Rule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "AbortIncompleteMultipartUpload": {"type": "object"},
                    "ExpirationDate": {"type": "string"},
                    "ExpirationInDays": {"type": "integer"},
                    "ExpiredObjectDeleteMarker": {"type": "boolean"},
                    "ObjectSizeGreaterThan": {"type": "string"},
                    "ObjectSizeLessThan": {"type": "string"},
                    "Status": {"type": "string"},
                    "Transition": {"type": "object"},
                    "Transitions": {"type": "array", "items": {"type": "object"}},
                    "NoncurrentVersionTransition": {"type": "object"},
                    "NoncurrentVersionTransitions": {
                        "type": "array",
                        "items": {"type": "object"},
                    },
                    "TagFilters": {"type": "array", "items": {"type": "object"}},
                },
                "required": ["Status"],
            }
        }
    }

    @pytest.fixture
    def rule_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(translate_custom_keywords(schema["definitions"]["Rule"]))

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "ExpiredObjectDeleteMarker": True},
            {"Status": "Enabled", "ExpirationInDays": 30},
            {"Status": "Enabled", "ExpiredObjectDeleteMarker": False, "ExpirationInDays": 30},
        ],
    )
    def test_accepts(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) == []

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "ExpiredObjectDeleteMarker": True, "TagFilters": []},
            {
                "Status": "Enabled",
                "ExpiredObjectDeleteMarker": False,
                "ExpirationDate": "2030-01-01T00:00:00Z",
            },
            {
                "Status": "Enabled",
                "ExpiredObjectDeleteMarker": False,
                "TagFilters": [{"Key": "k", "Value": "v"}],
            },
            {
                "Status": "Enabled",
                "ExpiredObjectDeleteMarker": True,
                "NoncurrentVersionTransitions": [
                    {"StorageClass": "GLACIER", "TransitionInDays": 30}
                ],
            },
        ],
    )
    def test_accepts_other_combinations(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) == []

    @pytest.mark.parametrize(
        "extra",
        [
            {"ExpirationInDays": 30},
            {"ExpirationDate": "2030-01-01T00:00:00Z"},
            {"TagFilters": [{"Key": "k", "Value": "v"}]},
        ],
    )
    def test_rejects_delete_marker_with(self, rule_validator, extra):
        rule = {"Status": "Enabled", "ExpiredObjectDeleteMarker": True, **extra}
        assert list(rule_validator.iter_errors(rule)) != []


def _alias_weights(*weights):
    return {"AdditionalVersionWeights": list(weights)}


class TestLambdaAliasRoutingAndProvisionedConcurrency:
    """Routing weights, the routed version, and the $LATEST combinations on AWS::Lambda::Alias."""

    BASE = {
        "type": "object",
        "properties": {
            "FunctionName": {"type": "string"},
            "FunctionVersion": {"type": "string"},
            "Name": {"type": "string"},
            "ProvisionedConcurrencyConfig": {
                "$ref": "#/definitions/ProvisionedConcurrencyConfiguration"
            },
            "RoutingConfig": {"$ref": "#/definitions/AliasRoutingConfiguration"},
        },
        "required": ["FunctionName", "FunctionVersion", "Name"],
        "definitions": {
            "AliasRoutingConfiguration": {
                "type": "object",
                "properties": {
                    "AdditionalVersionWeights": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {"$ref": "#/definitions/VersionWeight"},
                    }
                },
            },
            "ProvisionedConcurrencyConfiguration": {
                "type": "object",
                "properties": {"ProvisionedConcurrentExecutions": {"type": "integer"}},
                "required": ["ProvisionedConcurrentExecutions"],
            },
            "VersionWeight": {
                "type": "object",
                "properties": {
                    "FunctionVersion": {"type": "string"},
                    "FunctionWeight": {"type": "number"},
                },
                "required": ["FunctionVersion", "FunctionWeight"],
            },
        },
    }

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_alias"))
        return RegexValidator(translate_custom_keywords(patched))

    @staticmethod
    def _alias(**props):
        return {"FunctionName": "fn", "FunctionVersion": "1", "Name": "live", **props}

    @pytest.mark.parametrize(
        "props",
        [
            {},
            {"RoutingConfig": _alias_weights({"FunctionVersion": "2", "FunctionWeight": 0})},
            {"RoutingConfig": _alias_weights({"FunctionVersion": "2", "FunctionWeight": 1})},
            {"RoutingConfig": _alias_weights({"FunctionVersion": "12", "FunctionWeight": 0.05})},
            {"ProvisionedConcurrencyConfig": {"ProvisionedConcurrentExecutions": 1}},
            {"FunctionVersion": "$LATEST"},
            {"FunctionVersion": "$LATEST", "RoutingConfig": {}},
            {"FunctionVersion": "$LATEST", "RoutingConfig": {"AdditionalVersionWeights": []}},
        ],
    )
    def test_accepts(self, validator, props):
        assert list(validator.iter_errors(self._alias(**props))) == []

    @pytest.mark.parametrize(
        "props",
        [
            {
                "RoutingConfig": _alias_weights(
                    {"FunctionVersion": "2", "FunctionWeight": 0.1},
                    {"FunctionVersion": "3", "FunctionWeight": 0.1},
                )
            },
            {"RoutingConfig": _alias_weights({"FunctionVersion": "2", "FunctionWeight": 1.5})},
            {"RoutingConfig": _alias_weights({"FunctionVersion": "2", "FunctionWeight": -0.1})},
            {
                "RoutingConfig": _alias_weights(
                    {"FunctionVersion": "$LATEST", "FunctionWeight": 0.2}
                )
            },
            {"RoutingConfig": _alias_weights({"FunctionVersion": "live", "FunctionWeight": 0.2})},
            {"RoutingConfig": _alias_weights({"FunctionVersion": "+2", "FunctionWeight": 0.1})},
            {
                "RoutingConfig": _alias_weights(
                    {"FunctionVersion": "$LATEST.PUBLISHED", "FunctionWeight": 0.1}
                )
            },
            {"RoutingConfig": _alias_weights({"FunctionVersion": "", "FunctionWeight": 0.2})},
            {"ProvisionedConcurrencyConfig": {"ProvisionedConcurrentExecutions": 0}},
            {
                "FunctionVersion": "$LATEST",
                "RoutingConfig": _alias_weights({"FunctionVersion": "2", "FunctionWeight": 0.2}),
            },
            {
                "FunctionVersion": "$LATEST",
                "ProvisionedConcurrencyConfig": {"ProvisionedConcurrentExecutions": 1},
            },
        ],
    )
    def test_rejects(self, validator, props):
        assert list(validator.iter_errors(self._alias(**props))) != []


class TestS3BucketLifecycleDateDaysMix:
    """A lifecycle rule schedules its expiration and transitions by date or by days, not both."""

    BASE = {
        "definitions": {
            "Rule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "AbortIncompleteMultipartUpload": {"type": "object"},
                    "ExpirationDate": {"type": "string"},
                    "ExpirationInDays": {"type": "integer"},
                    "ExpiredObjectDeleteMarker": {"type": "boolean"},
                    "ObjectSizeGreaterThan": {"type": "string"},
                    "ObjectSizeLessThan": {"type": "string"},
                    "Status": {"type": "string"},
                    "Transition": {"type": "object"},
                    "Transitions": {"type": "array", "items": {"type": "object"}},
                    "NoncurrentVersionTransition": {"type": "object"},
                    "NoncurrentVersionTransitions": {
                        "type": "array",
                        "items": {"type": "object"},
                    },
                    "TagFilters": {"type": "array", "items": {"type": "object"}},
                },
                "required": ["Status"],
            }
        }
    }

    @pytest.fixture
    def rule_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(translate_custom_keywords(schema["definitions"]["Rule"]))

    DATE = "2030-01-01T00:00:00Z"

    @pytest.mark.parametrize(
        "rule",
        [
            {
                "Status": "Enabled",
                "ExpirationDate": "2030-01-01T00:00:00Z",
                "Transitions": [
                    {"StorageClass": "GLACIER", "TransitionDate": "2029-01-01T00:00:00Z"}
                ],
            },
            {
                "Status": "Enabled",
                "ExpirationInDays": 365,
                "Transition": {"StorageClass": "GLACIER", "TransitionInDays": 30},
            },
            {"Status": "Enabled", "ExpirationInDays": 365},
        ],
    )
    def test_accepts(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) == []

    @pytest.mark.parametrize(
        "rule",
        [
            {
                "Status": "Enabled",
                "ExpirationInDays": 365,
                "Transitions": [
                    {"StorageClass": "GLACIER", "TransitionDate": "2029-01-01T00:00:00Z"}
                ],
            },
            {
                "Status": "Enabled",
                "ExpirationDate": "2030-01-01T00:00:00Z",
                "Transition": {"StorageClass": "GLACIER", "TransitionInDays": 30},
            },
            {
                "Status": "Enabled",
                "Transitions": [
                    {"StorageClass": "STANDARD_IA", "TransitionInDays": 30},
                    {"StorageClass": "GLACIER", "TransitionDate": "2029-01-01T00:00:00Z"},
                ],
            },
        ],
    )
    def test_rejects_mix(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) != []


class TestLambdaLayerVersionPermission:
    """A layer version ARN with a version, and OrganizationId only next to a wildcard
    principal, on AWS::Lambda::LayerVersionPermission."""

    BASE = {
        "type": "object",
        "properties": {
            "Action": {"type": "string"},
            "LayerVersionArn": {"type": "string"},
            "OrganizationId": {"type": "string"},
            "Principal": {"type": "string"},
        },
        "required": ["LayerVersionArn", "Action", "Principal"],
    }
    LAYER = "arn:aws:lambda:us-east-1:123456789012:layer:my-layer_1"

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_layerversionpermission")
        )
        return RegexValidator(translate_custom_keywords(patched))

    @staticmethod
    def _permission(**props):
        return {"Action": "lambda:GetLayerVersion", "Principal": "123456789012", **props}

    @pytest.mark.parametrize(
        "props",
        [
            {"LayerVersionArn": LAYER + ":1"},
            {"LayerVersionArn": LAYER + ":12"},
            {"LayerVersionArn": "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:layer:l:3"},
            {"LayerVersionArn": LAYER + ":1", "Principal": "*"},
            {"LayerVersionArn": LAYER + ":1", "Principal": "*", "OrganizationId": "o-abcdefghij"},
        ],
    )
    def test_accepts(self, validator, props):
        assert list(validator.iter_errors(self._permission(**props))) == []

    @pytest.mark.parametrize(
        "props",
        [
            {"LayerVersionArn": LAYER},
            {"LayerVersionArn": "arn:aws-cn:lambda:cn-north-1:123456789012:layer:l"},
            {"LayerVersionArn": LAYER + ":1", "OrganizationId": "o-abcdefghij"},
            {
                "LayerVersionArn": LAYER + ":1",
                "Principal": "arn:aws:iam::123456789012:root",
                "OrganizationId": "o-abcdefghij",
            },
        ],
    )
    def test_rejects(self, validator, props):
        assert list(validator.iter_errors(self._permission(**props))) != []


class TestS3StorageLensConfiguration:
    """Include and Exclude are exclusive, scope buckets are ARNs, PrefixDelimiter is one
    character, and bucket-level data protection metrics need the account-level ones."""

    BASE = {
        "definitions": {
            "BucketsAndRegions": {
                "type": "object",
                "properties": {
                    "Buckets": {"type": "array", "items": {"$ref": "#/definitions/Arn"}},
                    "Regions": {"type": "array", "items": {"type": "string"}},
                },
            },
            "Arn": {"type": "string"},
            "AdvancedDataProtectionMetrics": {
                "type": "object",
                "properties": {"IsEnabled": {"type": "boolean"}},
            },
            "BucketLevel": {
                "type": "object",
                "properties": {
                    "AdvancedDataProtectionMetrics": {
                        "$ref": "#/definitions/AdvancedDataProtectionMetrics"
                    }
                },
            },
            "AccountLevel": {
                "type": "object",
                "properties": {
                    "AdvancedDataProtectionMetrics": {
                        "$ref": "#/definitions/AdvancedDataProtectionMetrics"
                    },
                    "BucketLevel": {"$ref": "#/definitions/BucketLevel"},
                },
                "required": ["BucketLevel"],
            },
            "StorageLensConfiguration": {
                "type": "object",
                "properties": {
                    "AccountLevel": {"$ref": "#/definitions/AccountLevel"},
                    "Exclude": {"$ref": "#/definitions/BucketsAndRegions"},
                    "Id": {"type": "string"},
                    "Include": {"$ref": "#/definitions/BucketsAndRegions"},
                    "IsEnabled": {"type": "boolean"},
                    "PrefixDelimiter": {"type": "string"},
                },
                "required": ["Id", "AccountLevel", "IsEnabled"],
            },
        }
    }

    ON = {"IsEnabled": True}
    BASIC = {"Id": "lens", "IsEnabled": True, "AccountLevel": {"BucketLevel": {}}}

    @pytest.fixture
    def config_validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_s3_storagelens")
        )
        schema = translate_custom_keywords(patched)
        config = schema["definitions"]["StorageLensConfiguration"]
        return RegexValidator({**config, "definitions": schema["definitions"]})

    @pytest.mark.parametrize(
        "config",
        [
            BASIC,
            {**BASIC, "Include": {"Buckets": ["arn:aws:s3:::bucket-a"]}},
            {**BASIC, "Exclude": {"Regions": ["us-east-1"]}},
            {**BASIC, "PrefixDelimiter": "/"},
            {
                **BASIC,
                "AccountLevel": {
                    "AdvancedDataProtectionMetrics": ON,
                    "BucketLevel": {"AdvancedDataProtectionMetrics": ON},
                },
            },
            {
                **BASIC,
                "AccountLevel": {
                    "BucketLevel": {"AdvancedDataProtectionMetrics": {"IsEnabled": False}}
                },
            },
        ],
    )
    def test_accepts(self, config_validator, config):
        assert list(config_validator.iter_errors(config)) == []

    @pytest.mark.parametrize(
        "config",
        [
            {
                **BASIC,
                "Include": {"Buckets": ["arn:aws:s3:::bucket-a"]},
                "Exclude": {"Buckets": ["arn:aws:s3:::bucket-b"]},
            },
            {**BASIC, "Include": {"Buckets": ["my-bucket"]}},
            {**BASIC, "PrefixDelimiter": "::"},
            {**BASIC, "AccountLevel": {"BucketLevel": {"AdvancedDataProtectionMetrics": ON}}},
        ],
    )
    def test_rejects(self, config_validator, config):
        assert list(config_validator.iter_errors(config)) != []


class TestLambdaAliasProvisionedConcurrencyOnWeightedAlias:
    """Provisioned concurrency is rejected on an alias with a non-empty AdditionalVersionWeights.
    The subschema leaves out type: array, because cfn-lint cannot decide a not over an array
    typed subschema whose entries hold Fn::GetAtt, the usual way to name the routed version."""

    @pytest.fixture(scope="class")
    def validator(self):
        return Draft7Validator(apply_patches({}, _load_manual("aws_lambda_alias")))

    PC = {"ProvisionedConcurrentExecutions": 1}

    @pytest.mark.parametrize(
        "alias",
        [
            {"ProvisionedConcurrencyConfig": PC},
            {"RoutingConfig": {"AdditionalVersionWeights": [{"FunctionVersion": "2"}]}},
            {"ProvisionedConcurrencyConfig": PC, "RoutingConfig": {}},
            {"ProvisionedConcurrencyConfig": PC, "RoutingConfig": {"AdditionalVersionWeights": []}},
        ],
    )
    def test_accepts(self, validator, alias):
        assert list(validator.iter_errors(alias)) == []

    def test_rejects_weighted_alias(self, validator):
        alias = {
            "ProvisionedConcurrencyConfig": self.PC,
            "RoutingConfig": {"AdditionalVersionWeights": [{"FunctionVersion": "2"}]},
        }
        assert list(validator.iter_errors(alias)) != []


class TestS3StorageLensGroupMatchAny:
    """A Storage Lens group matches at most 10 prefixes, suffixes or tags."""

    @pytest.fixture
    def definitions(self):
        base = {
            "definitions": {
                k: {"type": "array", "items": {}}
                for k in ("MatchAnyPrefix", "MatchAnySuffix", "MatchAnyTag")
            }
        }
        return apply_patches(base, _load_manual("aws_s3_storagelensgroup"))["definitions"]

    @pytest.mark.parametrize("name", ["MatchAnyPrefix", "MatchAnySuffix", "MatchAnyTag"])
    def test_accepts_ten(self, definitions, name):
        assert list(Draft7Validator(definitions[name]).iter_errors(list(range(10)))) == []

    @pytest.mark.parametrize("name", ["MatchAnyPrefix", "MatchAnySuffix", "MatchAnyTag"])
    def test_rejects_eleven(self, definitions, name):
        assert list(Draft7Validator(definitions[name]).iter_errors(list(range(11)))) != []
class TestS3BucketAndAccessPointNames:
    """Bucket names cannot look like an IP address or use a reserved prefix or suffix;
    access point names cannot end with -s3alias."""

    @pytest.fixture
    def bucket_name(self):
        base = {"properties": {"BucketName": {"type": "string", "maxLength": 63}}}
        schema = apply_patches(base, _load_manual("aws_s3_bucket"))
        return RegexValidator(schema["properties"]["BucketName"])

    @pytest.fixture
    def access_point_name(self):
        base = {"properties": {"Name": {"type": "string", "maxLength": 50}}}
        schema = apply_patches(base, _load_manual("aws_s3_accesspoint"))
        return RegexValidator(schema["properties"]["Name"])

    @pytest.mark.parametrize(
        "name",
        [
            "my-bucket",
            "logs.example.com",
            "192.168.5",
            "v1.2.3.4-data",
            "my-sthree-bucket",
            "x-s3",
            "data-xn--1",
            "my-s3alias-data",
            "data-mrap",
            "data-table-s3",
        ],
    )
    def test_bucket_accepts(self, bucket_name, name):
        assert list(bucket_name.iter_errors(name)) == []

    @pytest.mark.parametrize(
        "name",
        [
            "192.168.5.4",
            "xn--data",
            "sthree-my-data",
            "amzn-s3-demo-bucket",
            "my-data-s3alias",
            "my-data--ol-s3",
            "my-data.mrap",
            "my-data--x-s3",
            "my-data--table-s3",
            "-my-data",
        ],
    )
    def test_bucket_rejects(self, bucket_name, name):
        assert list(bucket_name.iter_errors(name)) != []

    @pytest.mark.parametrize("name", ["reports", "s3alias-reports", "reports-s3"])
    def test_access_point_accepts(self, access_point_name, name):
        assert list(access_point_name.iter_errors(name)) == []

    @pytest.mark.parametrize("name", ["reports-s3alias", "Reports", "reports-"])
    def test_access_point_rejects(self, access_point_name, name):
        assert list(access_point_name.iter_errors(name)) != []
class TestS3BucketLifecycleRuleActions:
    """A lifecycle rule needs an action, a positive ExpirationInDays, midnight dates, and no
    AbortIncompleteMultipartUpload in a tag-filtered rule."""

    BASE = {
        "definitions": {
            "iso8601UTC": {
                "type": "string",
                "pattern": (
                    "^(\\d{4})-(0[0-9]|1[0-2])-([0-2]\\d|3[01])"
                    "T([01]\\d|2[0-4]):([0-5]\\d):([0-6]\\d)((\\.\\d{3})?)Z$"
                ),
            },
            "Transition": {
                "type": "object",
                "properties": {
                    "StorageClass": {"type": "string"},
                    "TransitionDate": {"$ref": "#/definitions/iso8601UTC"},
                    "TransitionInDays": {"type": "integer"},
                },
            },
            "Rule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "AbortIncompleteMultipartUpload": {"type": "object"},
                    "ExpirationDate": {"$ref": "#/definitions/iso8601UTC"},
                    "ExpirationInDays": {"type": "integer"},
                    "ExpiredObjectDeleteMarker": {"type": "boolean"},
                    "Id": {"type": "string"},
                    "NoncurrentVersionExpiration": {"type": "object"},
                    "NoncurrentVersionExpirationInDays": {"type": "integer"},
                    "NoncurrentVersionTransition": {"type": "object"},
                    "NoncurrentVersionTransitions": {
                        "type": "array",
                        "items": {"type": "object"},
                    },
                    "ObjectSizeGreaterThan": {"type": "string"},
                    "ObjectSizeLessThan": {"type": "string"},
                    "Prefix": {"type": "string"},
                    "Status": {"type": "string"},
                    "TagFilters": {"type": "array", "items": {"type": "object"}},
                    "Transition": {"$ref": "#/definitions/Transition"},
                    "Transitions": {
                        "type": "array",
                        "items": {"$ref": "#/definitions/Transition"},
                    },
                },
                "required": ["Status"],
            },
        }
    }

    TAG = {"Key": "env", "Value": "dev"}

    @pytest.fixture
    def rule_validator(self):
        schema = translate_custom_keywords(apply_patches(self.BASE, _load_manual("aws_s3_bucket")))
        return Draft7Validator({**schema["definitions"]["Rule"], "definitions": schema["definitions"]})

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "Prefix": "logs/", "ExpirationInDays": 30},
            {"Status": "Enabled", "ExpirationInDays": 1},
            {"Status": "Enabled", "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}},
            {"Status": "Enabled", "ExpiredObjectDeleteMarker": True},
            {"Status": "Enabled", "NoncurrentVersionExpiration": {"NoncurrentDays": 30}},
            {"Status": "Enabled", "NoncurrentVersionExpirationInDays": 30},
            {"Status": "Enabled", "NoncurrentVersionTransition": {"StorageClass": "GLACIER"}},
            {"Status": "Enabled", "Transition": {"StorageClass": "GLACIER", "TransitionInDays": 0}},
            {"Status": "Enabled", "ExpirationDate": "2030-01-01T00:00:00Z"},
            {"Status": "Enabled", "ExpirationDate": "2030-01-01T00:00:00.000Z"},
            {
                "Status": "Enabled",
                "Transitions": [
                    {"StorageClass": "GLACIER", "TransitionDate": "2030-01-01T00:00:00Z"}
                ],
            },
            {
                "Status": "Enabled",
                "Prefix": "uploads/",
                "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
            },
            {"Status": "Enabled", "TagFilters": [TAG], "ExpirationInDays": 30},
            {
                "Status": "Enabled",
                "TagFilters": [],
                "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
            },
        ],
    )
    def test_accepts(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) == []

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "Prefix": "logs/"},
            {"Status": "Enabled", "Transitions": []},
            {"Status": "Enabled", "ExpirationInDays": 0},
            {"Status": "Enabled", "ExpirationDate": "2030-01-01T12:30:00Z"},
            {
                "Status": "Enabled",
                "Transitions": [
                    {"StorageClass": "GLACIER", "TransitionDate": "2030-01-01T12:30:00Z"}
                ],
            },
            {
                "Status": "Enabled",
                "TagFilters": [TAG],
                "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
            },
        ],
    )
    def test_rejects(self, rule_validator, rule):
        assert list(rule_validator.iter_errors(rule)) != []


class TestS3BucketKmsMasterKeyId:
    """KMSMasterKeyID is only accepted with a KMS SSEAlgorithm, not with AES256."""

    # ServerSideEncryptionByDefault as published in the AWS::S3::Bucket provider schema.
    BASE = {
        "definitions": {
            "ServerSideEncryptionByDefault": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "KMSMasterKeyID": {"type": "string"},
                    "SSEAlgorithm": {
                        "type": "string",
                        "enum": ["aws:kms", "AES256", "aws:kms:dsse"],
                    },
                },
                "required": ["SSEAlgorithm"],
            }
        }
    }

    KEY = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"

    @pytest.fixture(scope="class")
    def sse_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return RegexValidator(schema["definitions"]["ServerSideEncryptionByDefault"])

    @pytest.mark.parametrize(
        "sse",
        [
            {"SSEAlgorithm": "AES256"},
            {"SSEAlgorithm": "aws:kms"},
            {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": KEY},
            {"SSEAlgorithm": "aws:kms:dsse", "KMSMasterKeyID": KEY},
        ],
    )
    def test_accepts(self, sse_validator, sse):
        assert list(sse_validator.iter_errors(sse)) == []

    def test_rejects_key_with_aes256(self, sse_validator):
        sse = {"SSEAlgorithm": "AES256", "KMSMasterKeyID": self.KEY}
        assert list(sse_validator.iter_errors(sse)) != []


class TestS3ExpressDirectoryBucketKmsMasterKeyId:
    """KMSMasterKeyID is only accepted with aws:kms on a directory bucket, not with AES256."""

    # ServerSideEncryptionByDefault as published in the AWS::S3Express::DirectoryBucket
    # provider schema, whose SSEAlgorithm is only aws:kms or AES256.
    BASE = {
        "definitions": {
            "ServerSideEncryptionByDefault": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "KMSMasterKeyID": {"type": "string"},
                    "SSEAlgorithm": {"type": "string", "enum": ["aws:kms", "AES256"]},
                },
                "required": ["SSEAlgorithm"],
            }
        }
    }

    KEY = TestS3BucketKmsMasterKeyId.KEY

    @pytest.fixture(scope="class")
    def sse_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3express_directorybucket"))
        return RegexValidator(schema["definitions"]["ServerSideEncryptionByDefault"])

    @pytest.mark.parametrize(
        "sse",
        [
            {"SSEAlgorithm": "AES256"},
            {"SSEAlgorithm": "aws:kms"},
            {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": KEY},
        ],
    )
    def test_accepts(self, sse_validator, sse):
        assert list(sse_validator.iter_errors(sse)) == []

    def test_rejects_key_with_aes256(self, sse_validator):
        sse = {"SSEAlgorithm": "AES256", "KMSMasterKeyID": self.KEY}
        assert list(sse_validator.iter_errors(sse)) != []


class TestS3ExpressNamesAndSettings:
    """Directory bucket and access point name suffixes, KMS key form, bucket keys, and
    lifecycle actions on S3 Express."""

    BASE = {
        "properties": {"BucketName": {"type": "string", "maxLength": 63}},
        "definitions": {
            "ServerSideEncryptionByDefault": {
                "type": "object",
                "properties": {
                    "KMSMasterKeyID": {"type": "string"},
                    "SSEAlgorithm": {"type": "string", "enum": ["aws:kms", "AES256"]},
                },
                "required": ["SSEAlgorithm"],
            },
            "ServerSideEncryptionRule": {
                "type": "object",
                "properties": {
                    "BucketKeyEnabled": {"type": "boolean"},
                    "ServerSideEncryptionByDefault": {
                        "$ref": "#/definitions/ServerSideEncryptionByDefault"
                    },
                },
            },
            "Rule": {
                "type": "object",
                "properties": {
                    "AbortIncompleteMultipartUpload": {"type": "object"},
                    "ExpirationInDays": {"type": "integer"},
                    "Prefix": {"type": "string"},
                    "Status": {"type": "string"},
                },
                "required": ["Status"],
            },
        },
    }

    @pytest.fixture
    def schema(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_s3express_directorybucket")
        )
        return translate_custom_keywords(patched)

    def _validator(self, schema, definition):
        return RegexValidator(
            {**schema["definitions"][definition], "definitions": schema["definitions"]}
        )

    @pytest.mark.parametrize("name", ["b0--use1-az4--x-s3", "my-bucket--usw2-lax1-az1--x-s3"])
    def test_bucket_name_accepts(self, schema, name):
        assert list(RegexValidator(schema["properties"]["BucketName"]).iter_errors(name)) == []

    @pytest.mark.parametrize(
        "name",
        [
            "my-directory-bucket",
            "my.bucket--use1-az4--x-s3",
            "b0--x-s3",
            "xn--b0--use1-az4--x-s3",
            "sthree-b0--use1-az4--x-s3",
            "amzn-s3-demo-b0--use1-az4--x-s3",
        ],
    )
    def test_bucket_name_rejects(self, schema, name):
        assert list(RegexValidator(schema["properties"]["BucketName"]).iter_errors(name)) != []

    KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"

    @pytest.mark.parametrize(
        "rule",
        [
            {
                "BucketKeyEnabled": True,
                "ServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": KEY_ARN,
                },
            },
            {
                "ServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": "1234abcd-12ab-34cd-56ef-1234567890ab",
                }
            },
            {
                "BucketKeyEnabled": False,
                "ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            },
        ],
    )
    def test_encryption_accepts(self, schema, rule):
        assert list(self._validator(schema, "ServerSideEncryptionRule").iter_errors(rule)) == []

    @pytest.mark.parametrize(
        "rule",
        [
            {
                "BucketKeyEnabled": False,
                "ServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": KEY_ARN,
                },
            },
            {
                "BucketKeyEnabled": True,
                "ServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": "alias/my-key",
                },
            },
            {
                "ServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": "arn:aws:kms:us-east-1:123456789012:alias/my-key",
                },
            },
        ],
    )
    def test_encryption_rejects(self, schema, rule):
        assert list(self._validator(schema, "ServerSideEncryptionRule").iter_errors(rule)) != []

    @pytest.mark.parametrize(
        "rule",
        [
            {"Status": "Enabled", "Prefix": "logs/", "ExpirationInDays": 30},
            {"Status": "Enabled", "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}},
        ],
    )
    def test_lifecycle_accepts(self, schema, rule):
        assert list(self._validator(schema, "Rule").iter_errors(rule)) == []

    def test_lifecycle_rejects(self, schema):
        rule = {"Status": "Enabled", "Prefix": "logs/"}
        assert list(self._validator(schema, "Rule").iter_errors(rule)) != []

    @pytest.fixture
    def access_point_name(self):
        base = {"properties": {"Name": {"type": "string", "maxLength": 50}}}
        schema = apply_patches(base, _load_manual("aws_s3express_accesspoint"))
        return RegexValidator(schema["properties"]["Name"])

    def test_access_point_name_accepts(self, access_point_name):
        assert list(access_point_name.iter_errors("ap--use1-az4--xa-s3")) == []

    @pytest.mark.parametrize("name", ["myap", "ap--use1-az4--x-s3"])
    def test_access_point_name_rejects(self, access_point_name, name):
        assert list(access_point_name.iter_errors(name)) != []


class TestS3BucketRedirectRuleReplaceKey:
    """ReplaceKeyWith and ReplaceKeyPrefixWith cannot both be set on a RedirectRule."""

    BASE = {
        "definitions": {
            "RedirectRule": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "HostName": {"type": "string"},
                    "ReplaceKeyPrefixWith": {"type": "string"},
                    "ReplaceKeyWith": {"type": "string"},
                },
            }
        }
    }

    @pytest.fixture
    def redirect_rule_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(translate_custom_keywords(schema["definitions"]["RedirectRule"]))

    @pytest.mark.parametrize(
        "redirect_rule",
        [
            {"HostName": "example.com"},
            {"ReplaceKeyWith": "index.html"},
            {"ReplaceKeyPrefixWith": "docs/"},
        ],
    )
    def test_accepts(self, redirect_rule_validator, redirect_rule):
        assert list(redirect_rule_validator.iter_errors(redirect_rule)) == []

    def test_rejects_both_replace_keys(self, redirect_rule_validator):
        redirect_rule = {"ReplaceKeyWith": "index.html", "ReplaceKeyPrefixWith": "docs/"}
        assert list(redirect_rule_validator.iter_errors(redirect_rule)) != []


class TestS3BucketWebsiteRedirectAllRequestsTo:
    """RedirectAllRequestsTo excludes every other website setting."""

    BASE = {
        "definitions": {
            "WebsiteConfiguration": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "ErrorDocument": {"type": "string"},
                    "IndexDocument": {"type": "string"},
                    "RedirectAllRequestsTo": {"type": "object"},
                    "RoutingRules": {"type": "array", "items": {"type": "object"}},
                },
            }
        }
    }

    @pytest.fixture
    def website_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(
            translate_custom_keywords(schema["definitions"]["WebsiteConfiguration"])
        )

    @pytest.mark.parametrize(
        "website",
        [
            {"RedirectAllRequestsTo": {"HostName": "example.com"}},
            {"IndexDocument": "index.html", "ErrorDocument": "error.html"},
            # CloudFormation drops an empty list before calling S3.
            {"RedirectAllRequestsTo": {"HostName": "example.com"}, "RoutingRules": []},
        ],
    )
    def test_accepts(self, website_validator, website):
        assert list(website_validator.iter_errors(website)) == []

    @pytest.mark.parametrize("other", ["ErrorDocument", "IndexDocument"])
    def test_rejects_redirect_with_document(self, website_validator, other):
        website = {"RedirectAllRequestsTo": {"HostName": "example.com"}, other: "page.html"}
        assert list(website_validator.iter_errors(website)) != []

    def test_rejects_redirect_with_routing_rules(self, website_validator):
        website = {
            "RedirectAllRequestsTo": {"HostName": "example.com"},
            "IndexDocument": "index.html",
            "RoutingRules": [{"RedirectRule": {"HostName": "example.com"}}],
        }
        assert list(website_validator.iter_errors(website)) != []


class TestS3BucketWebsiteRoutingRulesNeedIndex:
    """RoutingRules need an IndexDocument."""

    BASE = {
        "definitions": {
            "WebsiteConfiguration": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "ErrorDocument": {"type": "string"},
                    "IndexDocument": {"type": "string"},
                    "RedirectAllRequestsTo": {"type": "object"},
                    "RoutingRules": {"type": "array", "items": {"type": "object"}},
                },
            }
        }
    }

    @pytest.fixture
    def website_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(
            translate_custom_keywords(schema["definitions"]["WebsiteConfiguration"])
        )

    @pytest.mark.parametrize(
        "website",
        [
            {
                "IndexDocument": "index.html",
                "RoutingRules": [{"RedirectRule": {"HostName": "example.com"}}],
            },
            {"ErrorDocument": "error.html"},
            {"ErrorDocument": "error.html", "RoutingRules": []},
        ],
    )
    def test_accepts(self, website_validator, website):
        assert list(website_validator.iter_errors(website)) == []

    def test_rejects_routing_rules_without_index(self, website_validator):
        website = {
            "ErrorDocument": "error.html",
            "RoutingRules": [{"RedirectRule": {"HostName": "example.com"}}],
        }
        assert list(website_validator.iter_errors(website)) != []


class TestS3BucketMetadataConfigurationVersions:
    """A bucket takes MetadataConfiguration or the older MetadataTableConfiguration, not both."""

    BASE = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "BucketName": {"type": "string"},
            "MetadataConfiguration": {"type": "object"},
            "MetadataTableConfiguration": {"type": "object"},
        },
    }

    @pytest.fixture
    def bucket_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(translate_custom_keywords(schema))

    @pytest.mark.parametrize("key", ["MetadataConfiguration", "MetadataTableConfiguration"])
    def test_accepts_one(self, bucket_validator, key):
        assert list(bucket_validator.iter_errors({key: {}})) == []

    def test_rejects_both(self, bucket_validator):
        bucket = {"MetadataConfiguration": {}, "MetadataTableConfiguration": {}}
        assert list(bucket_validator.iter_errors(bucket)) != []


class TestS3BucketMetadataTableEncryptionKmsKey:
    """An aws:kms metadata table needs a KmsKeyArn."""

    BASE = {
        "definitions": {
            "MetadataTableEncryptionConfiguration": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "KmsKeyArn": {"type": "string"},
                    "SseAlgorithm": {"type": "string", "enum": ["aws:kms", "AES256"]},
                },
                "required": ["SseAlgorithm"],
            }
        }
    }

    KEY = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"

    @pytest.fixture
    def encryption_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(schema["definitions"]["MetadataTableEncryptionConfiguration"])

    @pytest.mark.parametrize(
        "encryption",
        [{"SseAlgorithm": "AES256"}, {"SseAlgorithm": "aws:kms", "KmsKeyArn": KEY}],
    )
    def test_accepts(self, encryption_validator, encryption):
        assert list(encryption_validator.iter_errors(encryption)) == []

    def test_rejects_kms_without_key(self, encryption_validator):
        assert list(encryption_validator.iter_errors({"SseAlgorithm": "aws:kms"})) != []


class TestS3BucketMetadataRecordExpiration:
    """Enabled journal record expiration needs Days between 7 and 2147483647."""

    BASE = {
        "definitions": {
            "RecordExpiration": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "Days": {"type": "integer"},
                    "Expiration": {"type": "string", "enum": ["ENABLED", "DISABLED"]},
                },
                "required": ["Expiration"],
            }
        }
    }

    @pytest.fixture
    def expiration_validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_s3_bucket"))
        return Draft7Validator(schema["definitions"]["RecordExpiration"])

    @pytest.mark.parametrize(
        "expiration",
        [
            {"Expiration": "ENABLED", "Days": 7},
            {"Expiration": "ENABLED", "Days": 2147483647},
            {"Expiration": "DISABLED"},
        ],
    )
    def test_accepts(self, expiration_validator, expiration):
        assert list(expiration_validator.iter_errors(expiration)) == []

    @pytest.mark.parametrize(
        "expiration",
        [
            {"Expiration": "ENABLED", "Days": 6},
            {"Expiration": "ENABLED", "Days": 2147483648},
            {"Expiration": "ENABLED"},
        ],
    )
    def test_rejects(self, expiration_validator, expiration):
        assert list(expiration_validator.iter_errors(expiration)) != []


_LAMBDA_ROLE = "arn:aws:iam::123456789012:role/r"
_LAMBDA_IMAGE = "123456789012.dkr.ecr.us-east-1.amazonaws.com/repo:latest"
_LAMBDA_S3 = {"S3Bucket": "my-bucket", "S3Key": "code.zip"}
_LAMBDA_EFS = [
    {
        "Arn": "arn:aws:elasticfilesystem:us-east-1:123456789012:access-point/fsap-0123456789abcdef0",
        "LocalMountPath": "/mnt/efs",
    }
]
_LAMBDA_CSC = "arn:aws:lambda:us-east-1:123456789012:code-signing-config:csc-0123456789abcdef0"


def _lambda_zip(**props):
    function = {
        "Role": _LAMBDA_ROLE,
        "Runtime": "python3.12",
        "Handler": "index.handler",
        "Code": {"ZipFile": "def handler(e, c):\n    return 0\n"},
    }
    function.update(props)
    return {k: v for k, v in function.items() if v is not None}


def _lambda_image(**props):
    return {
        "Role": _LAMBDA_ROLE,
        "PackageType": "Image",
        "Code": {"ImageUri": _LAMBDA_IMAGE},
        **props,
    }


class TestLambdaFunctionPackageTypeAndCode:
    """Code source pairing, PackageType-dependent properties, file systems without a VPC,
    and accelerators without a capacity provider on AWS::Lambda::Function."""

    BASE = {
        "type": "object",
        "properties": {
            "Role": {"type": "string"},
            "Runtime": {"type": "string"},
            "Handler": {"type": "string"},
            "PackageType": {"type": "string", "enum": ["Image", "Zip"]},
            "Code": {"$ref": "#/definitions/Code"},
            "CodeSigningConfigArn": {"type": "string"},
            "ImageConfig": {"type": "object"},
            "TenancyConfig": {"type": "object"},
            "SnapStart": {"type": "object"},
            "FileSystemConfigs": {"type": "array"},
            "VpcConfig": {"type": "object"},
            "AcceleratorConfig": {"type": "object"},
            "CapacityProviderConfig": {"type": "object"},
        },
        "required": ["Code", "Role"],
        "definitions": {
            "Code": {
                "type": "object",
                "properties": {
                    "ImageUri": {"type": "string"},
                    "S3Bucket": {"type": "string"},
                    "S3Key": {"type": "string"},
                    "S3ObjectStorageMode": {"type": "string"},
                    "S3ObjectVersion": {"type": "string"},
                    "ZipFile": {"type": "string"},
                },
            },
        },
    }

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_function")
        )
        return DependentRequiredValidator(translate_custom_keywords(patched))

    @pytest.mark.parametrize(
        "function",
        [
            _lambda_zip(),
            _lambda_zip(Code=_LAMBDA_S3),
            _lambda_zip(Code={**_LAMBDA_S3, "S3ObjectVersion": "v1"}),
            _lambda_zip(PackageType="Zip", Code=_LAMBDA_S3),
            _lambda_zip(Code=_LAMBDA_S3, CodeSigningConfigArn=_LAMBDA_CSC),
            _lambda_zip(Code={**_LAMBDA_S3, "S3ObjectStorageMode": "REFERENCE"}),
            _lambda_image(),
            _lambda_image(ImageConfig={"Command": ["app.handler"]}),
            # Lambda ignores the other code sources of an image function.
            _lambda_image(Code={"ImageUri": _LAMBDA_IMAGE, "S3Bucket": "my-bucket"}),
            _lambda_image(Code={"ImageUri": _LAMBDA_IMAGE, "S3Key": "code.zip"}),
            _lambda_zip(
                FileSystemConfigs=_LAMBDA_EFS,
                VpcConfig={"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]},
            ),
            _lambda_zip(FileSystemConfigs=[]),
            # Today's limit of a new feature, left to a cfn-lint rule.
            _lambda_zip(
                Code=_LAMBDA_S3,
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                SnapStart={"ApplyOn": "PublishedVersions"},
            ),
            _lambda_zip(Code=_LAMBDA_S3, SnapStart={"ApplyOn": "PublishedVersions"}),
            _lambda_zip(
                AcceleratorConfig={"AcceleratorMemorySize": 24},
                CapacityProviderConfig={"LambdaManagedInstancesCapacityProviderConfig": {}},
            ),
        ],
    )
    def test_accepts(self, validator, function):
        assert list(validator.iter_errors(function)) == []

    @pytest.mark.parametrize(
        "function",
        [
            # S3 Bucket and Key are required for uploading with S3 parameters.
            _lambda_zip(Code={"S3Bucket": "my-bucket"}),
            _lambda_zip(Code={"S3Key": "code.zip"}),
            # Please do not provide other FunctionCode parameters when providing a ZipFile.
            _lambda_zip(Code={"ZipFile": "x", **_LAMBDA_S3}),
            _lambda_zip(Code={"ZipFile": "x", "S3Key": "code.zip"}),
            # ImageUri is required.
            _lambda_image(Code=_LAMBDA_S3),
            # Code signing is not supported for functions created with container images.
            _lambda_image(CodeSigningConfigArn=_LAMBDA_CSC),
            # Do not include S3ObjectStorageMode when the function PackageType is Image.
            _lambda_image(Code={"ImageUri": _LAMBDA_IMAGE, "S3ObjectStorageMode": "REFERENCE"}),
            # Runtime and Handler are mandatory parameters for functions created with
            # deployment packages.
            _lambda_zip(Handler=None),
            _lambda_zip(PackageType="Zip", Handler=None),
            # The ImageConfig parameter is not supported for functions created with
            # deployment packages.
            _lambda_zip(ImageConfig={"Command": ["app.handler"]}),
            # Please provide a source for function code.
            _lambda_zip(Code={"ImageUri": _LAMBDA_IMAGE}),
            _lambda_zip(Code={}),
            # Function must be configured to execute in a VPC to reference access point ...
            _lambda_zip(FileSystemConfigs=_LAMBDA_EFS),
            # AcceleratorConfig can't be specified unless creating a Lambda Managed Instance
            # function.
            _lambda_zip(AcceleratorConfig={"AcceleratorMemorySize": 24}),
        ],
    )
    def test_rejects(self, validator, function):
        assert list(validator.iter_errors(function)) != []

    def test_zip_code_source(self):
        # These constraints overlap, so they are compared as written. requiredOr and not anyOf:
        # a plain anyOf reports an error when each source sits under its own Fn::If.
        (root,) = [op for op in _load_manual("aws_lambda_function") if op["path"] == "/allOf"]
        assert root["value"][1]["then"]["properties"]["Code"] == {
            "type": "object",
            "dependentExcluded": {"ZipFile": ["S3Bucket", "S3Key"]},
            "dependentRequired": {"S3Bucket": ["S3Key"], "S3Key": ["S3Bucket"]},
            "requiredOr": ["ZipFile", "S3Bucket"],
        }


class TestRdsDbClusterMasterUsernameDependency:
    # MasterUserPassword needs MasterUsername on a new cluster. A cluster restored from a
    # snapshot or a source cluster inherits the user name, so the pair is not required there.
    @pytest.fixture(scope="class")
    def validator(self):
        return Draft7Validator(apply_patches({}, _load_manual("aws_rds_dbcluster")))

    @pytest.mark.parametrize(
        "cluster",
        [
            {"MasterUsername": "dbadmin", "MasterUserPassword": "password1"},
            {"MasterUsername": "dbadmin"},
            {"MasterUserPassword": "password1", "SnapshotIdentifier": "snap"},
            {"MasterUserPassword": "password1", "SourceDBClusterIdentifier": "source"},
            {"SnapshotIdentifier": "snap"},
            {},
        ],
    )
    def test_accepts(self, validator, cluster):
        assert list(validator.iter_errors(cluster)) == []

    def test_rejects_password_without_username(self, validator):
        assert list(validator.iter_errors({"MasterUserPassword": "password1"})) != []


PatternAndDependentRequiredValidator = validators.extend(
    Draft7Validator,
    {
        "pattern": _regex_pattern,
        "dependentRequired": Draft202012Validator.VALIDATORS["dependentRequired"],
    },
)


class TestRoute53RecordSetRouting:
    """Weight and TTL ranges, MultiValueAnswer, routing policy pairing and exclusivity,
    and geoproximity coordinates on AWS::Route53::RecordSet and the record sets of
    AWS::Route53::RecordSetGroup."""

    COORDINATES = {
        "type": "object",
        "properties": {
            "Latitude": {"type": "string", "pattern": "[-+]?[0-9]{1,2}(\\.[0-9]{0,2})?"},
            "Longitude": {"type": "string", "pattern": "[-+]?[0-9]{1,3}(\\.[0-9]{0,2})?"},
        },
        "required": ["Longitude", "Latitude"],
    }
    RECORD_PROPERTIES = {
        "Name": {"type": "string"},
        "Type": {"type": "string"},
        "SetIdentifier": {"type": "string"},
        "Region": {"type": "string"},
        "Failover": {"type": "string"},
        "GeoLocation": {"type": "object"},
        "GeoProximityLocation": {"type": "object"},
        "CidrRoutingConfig": {"type": "object"},
    }
    RECORD_SET_BASE = {
        "type": "object",
        "properties": {
            **RECORD_PROPERTIES,
            "AZAffinity": {"type": "object"},
            "MultiValueAnswer": {"$ref": "#/definitions/MultiValueAnswer"},
            "TTL": {"$ref": "#/definitions/TTL"},
            "Weight": {"$ref": "#/definitions/Weight"},
        },
        "definitions": {
            "Coordinates": COORDINATES,
            "MultiValueAnswer": {"type": "boolean"},
            "TTL": {"type": "string"},
            "Weight": {"type": "integer"},
        },
    }
    RECORD_SET_GROUP_BASE = {
        "type": "object",
        "properties": {
            "RecordSets": {
                "type": "array",
                "items": {"$ref": "#/definitions/RecordSet"},
                "uniqueItems": True,
            }
        },
        "definitions": {
            "Coordinates": {
                "type": "object",
                "properties": {
                    "Latitude": {"type": "string"},
                    "Longitude": {"type": "string"},
                },
                "required": ["Latitude", "Longitude"],
            },
            "RecordSet": {
                "type": "object",
                "properties": {
                    **RECORD_PROPERTIES,
                    "GeoProximityLocation": {
                        "type": "object",
                        "properties": {"Coordinates": {"$ref": "#/definitions/Coordinates"}},
                    },
                    "MultiValueAnswer": {"type": "boolean"},
                    "TTL": {"type": "string"},
                    "Weight": {"type": "integer"},
                },
                "required": ["Type", "Name"],
            },
        },
    }

    def _schema(self, base, resource_dir):
        patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
        return translate_custom_keywords(patched)

    @pytest.fixture(scope="class")
    def record_set(self):
        return PatternAndDependentRequiredValidator(self._schema(self.RECORD_SET_BASE, "aws_route53_recordset"))

    @pytest.fixture(scope="class")
    def group(self):
        return PatternAndDependentRequiredValidator(
            self._schema(self.RECORD_SET_GROUP_BASE, "aws_route53_recordsetgroup")
        )

    @pytest.fixture(scope="class")
    def group_record(self):
        schema = self._schema(self.RECORD_SET_GROUP_BASE, "aws_route53_recordsetgroup")
        return PatternAndDependentRequiredValidator(
            {**schema["definitions"]["RecordSet"], "definitions": schema["definitions"]}
        )

    @pytest.fixture(scope="class")
    def coordinates(self):
        schema = self._schema(self.RECORD_SET_BASE, "aws_route53_recordset")
        return PatternAndDependentRequiredValidator(schema["definitions"]["Coordinates"])

    RECORD = {"HostedZoneName": "example.com.", "Name": "www.example.com.", "Type": "A"}
    ZONE = {"HostedZoneName": "example.com."}

    @pytest.mark.parametrize(
        "extra",
        [
            {},
            {"SetIdentifier": "a", "Weight": 0},
            {"SetIdentifier": "a", "Weight": 255},
            {"SetIdentifier": "a", "Failover": "PRIMARY"},
            {"SetIdentifier": "a", "MultiValueAnswer": True},
            {"SetIdentifier": "a", "GeoProximityLocation": {"AWSRegion": "us-east-1"}},
            {"TTL": "0"},
            {"TTL": "300"},
            {"TTL": "2147483647"},
            {"TTL": "+60"},
            {"TTL": "0060"},
            {"TTL": "02147483647"},
            {"TTL": "+0"},
            {"TTL": "+2147483647"},
            {"TTL": "-0"},
            {"TTL": "-00"},
        ],
    )
    def test_record_accepts(self, record_set, group_record, extra):
        record = {**self.RECORD, **extra}
        assert list(record_set.iter_errors(record)) == []
        if "AZAffinity" not in extra:
            assert list(group_record.iter_errors(record)) == []

    @pytest.mark.parametrize(
        "extra",
        [
            # Member must have value less than or equal to 255 / greater than or equal to 0
            {"SetIdentifier": "a", "Weight": 256},
            {"SetIdentifier": "a", "Weight": -1},
            # Member must have value less than or equal to 2147483647 / greater than or equal to 0
            {"TTL": "2147483648"},
            {"TTL": "-1"},
            {"TTL": "02147483648"},
            {"TTL": "60.0"},
            {"TTL": "+02147483648"},
            {"TTL": "-01"},
            {"TTL": "-"},
            {"TTL": "+-0"},
            # The MultiRecordAnswer boolean may not be false if present
            {"SetIdentifier": "a", "MultiValueAnswer": False},
            # Missing field 'SetIdentifier'
            {"Weight": 1},
            {"Failover": "PRIMARY"},
            {"GeoProximityLocation": {"AWSRegion": "us-east-1"}},
            # Expected exactly one of [...], but found none
            {"SetIdentifier": "a"},
            # Expected exactly one of [...], but found more than one
            {"SetIdentifier": "a", "Weight": 1, "Region": "us-east-1"},
            {"SetIdentifier": "a", "Weight": 1, "MultiValueAnswer": True},
            {
                "SetIdentifier": "a",
                "GeoLocation": {"CountryCode": "JP"},
                "GeoProximityLocation": {"AWSRegion": "us-east-1"},
            },
        ],
    )
    def test_record_rejects(self, record_set, group_record, extra):
        record = {**self.RECORD, **extra}
        assert list(record_set.iter_errors(record)) != []
        assert list(group_record.iter_errors(record)) != []

    def test_az_affinity_is_a_routing_policy(self, record_set):
        assert list(record_set.iter_errors({**self.RECORD, "AZAffinity": {}})) != []
        assert (
            list(
                record_set.iter_errors(
                    {**self.RECORD, "SetIdentifier": "a", "AZAffinity": {}, "Weight": 1}
                )
            )
            != []
        )

    @pytest.mark.parametrize(
        "coords",
        [
            {"Latitude": "47.61", "Longitude": "-122.33"},
            {"Latitude": "-90", "Longitude": "180"},
            {"Latitude": "+47.6", "Longitude": "180"},
            {"Latitude": "47.", "Longitude": "1"},
            {"Latitude": "47.61", "Longitude": "179.99"},
        ],
    )
    def test_coordinates_accept(self, coordinates, group, coords):
        assert list(coordinates.iter_errors(coords)) == []
        assert (
            list(
                group.iter_errors(
                    {
                        **self.ZONE,
                        "RecordSets": [
                            {
                                **self.RECORD,
                                "SetIdentifier": "a",
                                "GeoProximityLocation": {"Coordinates": coords},
                            }
                        ],
                    }
                )
            )
            == []
        )

    @pytest.mark.parametrize(
        "coords",
        [
            {"Latitude": "47.611", "Longitude": "-122.33"},
            {"Latitude": "47.61", "Longitude": "139.691"},
            {"Latitude": ".5", "Longitude": "1"},
            {"Latitude": "047.6", "Longitude": "1"},
            {"Latitude": "1e1", "Longitude": "1"},
            {"Latitude": "90.00", "Longitude": "1"},
        ],
    )
    def test_coordinates_reject(self, coordinates, coords):
        assert list(coordinates.iter_errors(coords)) != []

    def test_group_coordinates_reject(self, group):
        record = {
            **self.RECORD,
            "SetIdentifier": "a",
            "GeoProximityLocation": {"Coordinates": {"Latitude": "35.68", "Longitude": "139.691"}},
        }
        assert list(group.iter_errors({**self.ZONE, "RecordSets": [record]})) != []

    def test_group_record_sets_not_empty(self, group):
        # Property RecordSets cannot be empty.
        assert list(group.iter_errors({**self.ZONE, "RecordSets": []})) != []
        assert list(group.iter_errors({**self.ZONE, "RecordSets": [self.RECORD]})) == []


class TestLambdaEventSourceMappingSourceAndPosition:
    """Event source presence, AT_TIMESTAMP pairing, record age, function name, provisioned
    pollers with maximum concurrency, and the DocumentDB database name on
    AWS::Lambda::EventSourceMapping."""

    BASE = {
        "type": "object",
        "properties": {
            "FunctionName": {
                "type": "string",
                "maxLength": 140,
                "minLength": 1,
                "pattern": "(arn:(aws[a-zA-Z-]*)?:lambda:)?((eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?"
                "-[a-z]+-\\d{1}:)?(\\d{12}:)?(function:)?([a-zA-Z0-9-_]+)"
                "(:(\\$LATEST(\\.PUBLISHED)?|[a-zA-Z0-9-_]+))?",
            },
            "EventSourceArn": {"type": "string"},
            "SelfManagedEventSource": {"type": "object"},
            "StartingPosition": {"type": "string"},
            "StartingPositionTimestamp": {"type": "number"},
            "MaximumRecordAgeInSeconds": {"type": "integer"},
            "ScalingConfig": {"$ref": "#/definitions/ScalingConfig"},
            "ProvisionedPollerConfig": {"type": "object"},
            "DocumentDBEventSourceConfig": {"$ref": "#/definitions/DocumentDBEventSourceConfig"},
        },
        "required": ["FunctionName"],
        "definitions": {
            "ScalingConfig": {
                "type": "object",
                "properties": {"MaximumConcurrency": {"type": "integer"}},
            },
            "DocumentDBEventSourceConfig": {
                "type": "object",
                "properties": {
                    "CollectionName": {"type": "string"},
                    "DatabaseName": {"type": "string"},
                    "FullDocument": {"type": "string"},
                },
            },
        },
    }
    QUEUE = "arn:aws:sqs:us-east-1:123456789012:q"
    STREAM = "arn:aws:kinesis:us-east-1:123456789012:stream/s"

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_eventsourcemapping")
        )
        return PatternAndDependentRequiredValidator(translate_custom_keywords(patched))

    @pytest.mark.parametrize(
        "mapping",
        [
            {"FunctionName": "fn", "EventSourceArn": QUEUE},
            {"FunctionName": "fn", "SelfManagedEventSource": {}},
            {"FunctionName": "fn", "EventSourceArn": STREAM, "StartingPosition": "LATEST"},
            {
                "FunctionName": "fn",
                "EventSourceArn": STREAM,
                "StartingPosition": "AT_TIMESTAMP",
                "StartingPositionTimestamp": 1700000000,
            },
            {"FunctionName": "fn", "EventSourceArn": STREAM, "MaximumRecordAgeInSeconds": -1},
            {"FunctionName": "fn", "EventSourceArn": STREAM, "MaximumRecordAgeInSeconds": 60},
            {
                "FunctionName": "arn:aws:lambda:us-east-1:123456789012:function:my.fn:live",
                "EventSourceArn": QUEUE,
            },
            {"FunctionName": "123456789012:function:fn:$LATEST", "EventSourceArn": QUEUE},
            {"FunctionName": "function:fn", "EventSourceArn": QUEUE},
            {"FunctionName": "fn:live", "EventSourceArn": QUEUE},
            {"FunctionName": "a" * 64, "EventSourceArn": QUEUE},
            {
                "FunctionName": "fn",
                "EventSourceArn": QUEUE,
                "ScalingConfig": {"MaximumConcurrency": 2},
            },
            {
                "FunctionName": "fn",
                "EventSourceArn": QUEUE,
                "ScalingConfig": {},
                "ProvisionedPollerConfig": {"MinimumPollers": 2},
            },
            {
                "FunctionName": "fn",
                "EventSourceArn": "arn:aws:rds:us-east-1:123456789012:cluster:docdb",
                "DocumentDBEventSourceConfig": {"DatabaseName": "db", "CollectionName": "c"},
            },
        ],
    )
    def test_accepts(self, validator, mapping):
        assert list(validator.iter_errors(mapping)) == []

    @pytest.mark.parametrize(
        "mapping",
        [
            # Invalid request provided: Unrecognized event source.
            {"FunctionName": "fn"},
            # Need to specify a timestamp
            {"FunctionName": "fn", "EventSourceArn": STREAM, "StartingPosition": "AT_TIMESTAMP"},
            # Timestamp only valid with StartingPosition AT_TIMESTAMP
            {
                "FunctionName": "fn",
                "EventSourceArn": STREAM,
                "StartingPosition": "LATEST",
                "StartingPositionTimestamp": 1700000000,
            },
            {
                "FunctionName": "fn",
                "EventSourceArn": STREAM,
                "StartingPositionTimestamp": 1700000000,
            },
            # must be either -1 (forever) or between 60 and 604800 (inclusive)
            {"FunctionName": "fn", "EventSourceArn": STREAM, "MaximumRecordAgeInSeconds": 59},
            {"FunctionName": "fn", "EventSourceArn": STREAM, "MaximumRecordAgeInSeconds": 0},
            # Member must satisfy regular expression pattern
            {"FunctionName": "cdkpf fn", "EventSourceArn": QUEUE},
            {"FunctionName": "fn:a:b:c", "EventSourceArn": QUEUE},
            # Provisioned mode for SQS ESM does not support maximum concurrency feature.
            {
                "FunctionName": "fn",
                "EventSourceArn": QUEUE,
                "ScalingConfig": {"MaximumConcurrency": 2},
                "ProvisionedPollerConfig": {"MinimumPollers": 2},
            },
            # Invalid parameters: databaseName
            {
                "FunctionName": "fn",
                "EventSourceArn": "arn:aws:rds:us-east-1:123456789012:cluster:docdb",
                "DocumentDBEventSourceConfig": {"CollectionName": "c"},
            },
        ],
    )
    def test_rejects(self, validator, mapping):
        assert list(validator.iter_errors(mapping)) != []


class TestLambdaVersionProvisionedConcurrencyAndRuntimePolicy:
    """Provisioned concurrency minimum and the Manual runtime version ARN on
    AWS::Lambda::Version."""

    BASE = {
        "type": "object",
        "properties": {
            "FunctionName": {"type": "string"},
            "ProvisionedConcurrencyConfig": {
                "$ref": "#/definitions/ProvisionedConcurrencyConfiguration"
            },
            "RuntimePolicy": {"$ref": "#/definitions/RuntimePolicy"},
        },
        "required": ["FunctionName"],
        "definitions": {
            "ProvisionedConcurrencyConfiguration": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"ProvisionedConcurrentExecutions": {"type": "integer"}},
                "required": ["ProvisionedConcurrentExecutions"],
            },
            "RuntimePolicy": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "RuntimeVersionArn": {"type": "string"},
                    "UpdateRuntimeOn": {"type": "string"},
                },
                "required": ["UpdateRuntimeOn"],
            },
        },
    }
    RUNTIME = (
        "arn:aws:lambda:us-east-1::runtime:"
        "8b993aab9f05546fb8bbd006aab4afa21b3df8ffc81cb18683800e55613267c7"
    )

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_version")
        )
        return Draft7Validator(translate_custom_keywords(patched))

    @pytest.mark.parametrize(
        "version",
        [
            {"FunctionName": "fn"},
            {
                "FunctionName": "fn",
                "ProvisionedConcurrencyConfig": {"ProvisionedConcurrentExecutions": 1},
            },
            {"FunctionName": "fn", "RuntimePolicy": {"UpdateRuntimeOn": "Auto"}},
            {"FunctionName": "fn", "RuntimePolicy": {"UpdateRuntimeOn": "FunctionUpdate"}},
            {
                "FunctionName": "fn",
                "RuntimePolicy": {"UpdateRuntimeOn": "Manual", "RuntimeVersionArn": RUNTIME},
            },
        ],
    )
    def test_accepts(self, validator, version):
        assert list(validator.iter_errors(version)) == []

    @pytest.mark.parametrize(
        "version",
        [
            # Member must have value greater than or equal to 1
            {
                "FunctionName": "fn",
                "ProvisionedConcurrencyConfig": {"ProvisionedConcurrentExecutions": 0},
            },
            # Missing runtime version ARN. A runtime version ARN is required when
            # UpdateRuntimeVersionOn=Manual.
            {"FunctionName": "fn", "RuntimePolicy": {"UpdateRuntimeOn": "Manual"}},
        ],
    )
    def test_rejects(self, validator, version):
        assert list(validator.iter_errors(version)) != []


class TestMemoryDbClusterStringEnums:
    # The registry schema puts "type": "object" next to a $ref to a string enum, so no
    # value satisfies both. The provider patches drop the stray keyword (#166).
    PROVIDERS_DIR = EXTENSIONS_DIR.parent / "providers" / "aws_memorydb_cluster"
    ENUMS = {
        "DataTiering": ("DataTieringStatus", ["true", "false"]),
        "NetworkType": ("SupportedNetworkTypes", ["ipv4", "ipv6", "dual_stack"]),
        "IpDiscovery": ("SupportedIpDiscoveryTypes", ["ipv4", "ipv6"]),
    }

    @pytest.fixture(scope="class")
    def patched(self):
        schema = {
            "properties": {
                name: {"$ref": f"#/definitions/{definition}", "type": "object"}
                for name, (definition, _) in self.ENUMS.items()
            },
            "definitions": {
                definition: {"type": "string", "enum": values}
                for definition, values in self.ENUMS.values()
            },
        }
        for patch_file in sorted(self.PROVIDERS_DIR.glob("*.json")):
            schema = apply_patches(schema, json.loads(patch_file.read_text()))
        return schema

    @pytest.mark.parametrize("name", list(ENUMS))
    def test_no_type_beside_ref(self, patched, name):
        assert set(patched["properties"][name]) == {"$ref"}


class TestEc2EipDomain:
    # The registry schema declares Domain as a plain string and CloudFormation accepts any
    # value, storing "vpc" (propertyTransform). A provider patch that adds an enum would
    # reject values the service takes (#167).
    PROVIDERS_DIR = EXTENSIONS_DIR.parent / "providers" / "aws_ec2_eip"

    def test_domain_has_no_enum(self):
        schema = {"properties": {"Domain": {"type": "string"}}}
        for patch_file in sorted(self.PROVIDERS_DIR.glob("*.json")):
            schema = apply_patches(schema, json.loads(patch_file.read_text()))
        assert schema["properties"]["Domain"] == {"type": "string"}


class TestLambdaWebFunctionEndpointRevisionWeights:
    """RevisionWeights on AWS::Lambda::WebFunctionEndpoint cannot list the same entry twice."""

    BASE = {
        "type": "object",
        "properties": {
            "RevisionWeights": {
                "type": "array",
                "insertionOrder": False,
                "minItems": 1,
                "maxItems": 2,
                "items": {"$ref": "#/definitions/RevisionWeight"},
            },
        },
        "definitions": {
            "RevisionWeight": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "RevisionId": {"type": "string"},
                    "Weight": {"type": "integer", "minimum": 1, "maximum": 100},
                },
                "required": ["RevisionId", "Weight"],
            },
        },
    }

    @pytest.fixture(scope="class")
    def validator(self):
        patched = apply_patches(
            json.loads(json.dumps(self.BASE)), _load_manual("aws_lambda_webfunctionendpoint")
        )
        return Draft7Validator(translate_custom_keywords(patched))

    @pytest.mark.parametrize(
        "weights",
        [
            [{"RevisionId": "r1", "Weight": 100}],
            [{"RevisionId": "r1", "Weight": 50}, {"RevisionId": "r2", "Weight": 50}],
        ],
    )
    def test_accepts(self, validator, weights):
        assert list(validator.iter_errors({"RevisionWeights": weights})) == []

    def test_rejects_duplicate_entry(self, validator):
        # The revisionWeights must contain unique revisionIds
        weights = [{"RevisionId": "r1", "Weight": 50}, {"RevisionId": "r1", "Weight": 50}]
        assert list(validator.iter_errors({"RevisionWeights": weights})) != []


class TestCodeArtifactPermissionsPolicyDocumentMaxLength:
    # The registry schemas cap PermissionsPolicyDocument at 5120 characters. CodeArtifact
    # accepts a 7168-character policy on a domain and on a repository and rejects 7169.
    # The provider patches set 7168 while the registry value is 5120 (#176).
    PROVIDERS_DIR = EXTENSIONS_DIR.parent / "providers"
    RESOURCE_DIRS = ["aws_codeartifact_domain", "aws_codeartifact_repository"]

    def _patched(self, resource_dir, max_length):
        schema = {
            "properties": {
                "PermissionsPolicyDocument": {
                    "type": "object",
                    "minLength": 2,
                    "maxLength": max_length,
                }
            }
        }
        for patch_file in sorted((self.PROVIDERS_DIR / resource_dir).glob("*.json")):
            schema = apply_patches(schema, json.loads(patch_file.read_text()))
        return schema["properties"]["PermissionsPolicyDocument"]

    @pytest.mark.parametrize("resource_dir", RESOURCE_DIRS)
    def test_max_length_is_the_service_limit(self, resource_dir):
        assert self._patched(resource_dir, 5120) == {
            "type": "object",
            "minLength": 2,
            "maxLength": 7168,
        }

    @pytest.mark.parametrize("resource_dir", RESOURCE_DIRS)
    def test_another_registry_limit_is_kept(self, resource_dir):
        assert self._patched(resource_dir, 8192)["maxLength"] == 8192


class TestAppFlowFlowScheduleExpression:
    """ScheduleExpression follows the grammar AppFlow enforces on create (#174)."""

    BASE = {
        "definitions": {
            "ScheduledTriggerProperties": {
                "type": "object",
                "properties": {
                    "ScheduleExpression": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                    }
                },
            }
        }
    }

    @pytest.fixture(scope="class")
    def validator(self):
        schema = apply_patches(self.BASE, _load_manual("aws_appflow_flow"))
        return RegexValidator(
            schema["definitions"]["ScheduledTriggerProperties"]["properties"]["ScheduleExpression"]
        )

    # Every value below was accepted by a real AWS::AppFlow::Flow create.
    @pytest.mark.parametrize(
        "expression",
        [
            "rate(1hour)",
            "rate(1 hours)",
            "rate(1\thour)",
            "rate(30days)",
            "rate(999days)",
            "rate(0minutes)",
            "RATE(1hour)",
            "rate(1hour) ",
            "rate(1hour)\n",
            " rate(1hour)",
            "\trate(1hour)",
            "\nrate(1hour)",
            "\rrate(1hour)",
            "  rate(1hour)  ",
            "rate(1hour)\r",
            "rate(1hour)\t\n ",
            "cron(0 12 * * ? *)",
            "at(2027-06-01T00:00:00)",
            "at(2027-06-01T00:00)",
        ],
    )
    def test_accepts_expressions_the_service_accepts(self, validator, expression):
        assert list(validator.iter_errors(expression)) == []

    # Every value below was rejected by a real AWS::AppFlow::Flow create.
    @pytest.mark.parametrize(
        "expression",
        [
            "rate(30seconds)",
            "rate(1 weeks)",
            "rate(1.5hours)",
            "rate(1  hours)",
            "rate(1\u00a0hour)",
            "rate( 1hour)",
            "rate(1\nhour)",
            "rate(1\rhour)",
            "\u00a0rate(1hour)",
            "rate(1hour)\u00a0",
            "rate(1hour)foo",
            "rate(1hour)rate(2hours)",
            "cron(0 12 * * ? *)foo",
            "rate(1 hourx)",
            "foo",
        ],
    )
    def test_rejects_expressions_the_service_rejects(self, validator, expression):
        assert list(validator.iter_errors(expression)) != []
