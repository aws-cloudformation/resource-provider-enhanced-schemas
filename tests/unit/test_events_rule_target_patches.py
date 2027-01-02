"""Manual patch constraints on the targets of AWS::Events::Rule."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


_MAP = {"type": "object", "patternProperties": {"[a-zA-Z0-9]+": _STR}}

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "EventBusName": _STR,
        "EventPattern": {"type": ["string", "object"]},
        "RoleArn": _STR,
        "ScheduleExpression": _STR,
        "Targets": _list(_ref("Target")),
    },
    "definitions": {
        "BatchArrayProperties": _obj(Size=_INT),
        "BatchParameters": _obj(
            ArrayProperties=_ref("BatchArrayProperties"),
            JobDefinition=_STR,
            JobName=_STR,
            RetryStrategy=_ref("BatchRetryStrategy"),
        ),
        "BatchRetryStrategy": _obj(Attempts=_INT),
        "DeadLetterConfig": _obj(Arn=_STR),
        "HttpParameters": _obj(HeaderParameters=_MAP),
        "InputTransformer": _obj(InputPathsMap=_MAP, InputTemplate=_STR),
        "RedshiftDataParameters": _obj(
            Database=_STR, DbUser=_STR, SecretManagerArn=_STR, Sql=_STR, Sqls=_list(_STR)
        ),
        "SageMakerPipelineParameter": _obj(Name=_STR, Value=_STR),
        "SageMakerPipelineParameters": _obj(
            PipelineParameterList=_list(_ref("SageMakerPipelineParameter"))
        ),
        "SqsParameters": _obj(MessageGroupId=_STR),
        "Target": _obj(
            Arn=_STR,
            BatchParameters=_ref("BatchParameters"),
            DeadLetterConfig=_ref("DeadLetterConfig"),
            HttpParameters=_ref("HttpParameters"),
            Id=_STR,
            Input=_STR,
            InputPath=_STR,
            InputTransformer=_ref("InputTransformer"),
            RedshiftDataParameters=_ref("RedshiftDataParameters"),
            RoleArn=_STR,
            SageMakerPipelineParameters=_ref("SageMakerPipelineParameters"),
            SqsParameters=_ref("SqsParameters"),
        ),
    },
}

ROLE = "arn:aws:iam::123456789012:role/r"


def _arn(service, resource):
    return f"arn:aws:{service}:us-east-1:123456789012:{resource}"


LAMBDA = _arn("lambda", "function:f")
ECS = {"TaskDefinitionArn": _arn("ecs", "task-definition/t:1")}
JOB = {"JobDefinition": "jd", "JobName": "jn"}
RUN = {"RunCommandTargets": [{"Key": "tag:x", "Values": ["y"]}]}
SQL = {"Database": "db", "Sql": "select 1"}
PIPELINE = {"PipelineParameterList": [{"Name": "p", "Value": "v"}]}

# Targets that need a role, each with the parameters its service takes.
ROLE_TARGETS = {
    "api destination": {"Arn": _arn("events", "api-destination/d/1234")},
    "batch": {"Arn": _arn("batch", "job-queue/q"), "BatchParameters": JOB},
    "ecs": {"Arn": _arn("ecs", "cluster/c"), "EcsParameters": ECS},
    "kinesis": {
        "Arn": _arn("kinesis", "stream/s"),
        "KinesisParameters": {"PartitionKeyPath": "$.id"},
    },
    "redshift": {"Arn": _arn("redshift", "cluster:c"), "RedshiftDataParameters": SQL},
    "sagemaker": {
        "Arn": _arn("sagemaker", "pipeline/p"),
        "SageMakerPipelineParameters": PIPELINE,
    },
    "ssm document": {
        "Arn": "arn:aws:ssm:us-east-1::document/AWS-RunShellScript",
        "RunCommandParameters": RUN,
    },
    "states": {"Arn": _arn("states", "stateMachine:s")},
}


def _rule(*targets, **props):
    return {
        "EventPattern": {"source": ["my.app"]},
        "Targets": [{"Id": f"t{i}", **target} for i, target in enumerate(targets)],
        **props,
    }


def _batch(**params):
    return {
        "Arn": _arn("batch", "job-queue/q"),
        "RoleArn": ROLE,
        "BatchParameters": {**JOB, **params},
    }


def _redshift(**params):
    return {
        "Arn": _arn("redshift", "cluster:c"),
        "RoleArn": ROLE,
        "RedshiftDataParameters": {"Database": "db", **params},
    }


def _http(name):
    return {
        "Arn": _arn("execute-api", "abc/prod/GET/x"),
        "HttpParameters": {"HeaderParameters": {name: "v"}},
    }


def _sqs(group):
    return {"Arn": _arn("sqs", "q.fifo"), "SqsParameters": {"MessageGroupId": group}}


def _dlq(arn):
    return {"Arn": LAMBDA, "DeadLetterConfig": {"Arn": arn}}


@pytest.fixture(scope="module")
def rule():
    return _validator(BASE, "aws_events_rule")


@pytest.mark.parametrize("name", ROLE_TARGETS)
def test_role(rule, name):
    target = ROLE_TARGETS[name]
    assert _errors(rule, _rule({**target, "RoleArn": ROLE})) == []
    # RoleArn is required for target arn:aws:...
    assert _errors(rule, _rule(target))


def test_rule_role(rule):
    # The role of the rule stands in for the role of the target.
    assert _errors(rule, _rule(ROLE_TARGETS["kinesis"], RoleArn=ROLE)) == []


@pytest.mark.parametrize(
    "target",
    [
        pytest.param({"Arn": LAMBDA}, id="lambda"),
        pytest.param({"Arn": _arn("sns", "t")}, id="sns"),
        pytest.param({"Arn": _arn("sqs", "q")}, id="sqs"),
        pytest.param({"Arn": _arn("logs", "log-group:/aws/events/x")}, id="logs"),
        pytest.param(_dlq(_arn("sqs", "q")), id="dead-letter queue"),
        pytest.param(
            {"Arn": LAMBDA, "SageMakerPipelineParameters": {}}, id="empty pipeline parameters"
        ),
        pytest.param(
            {"Arn": LAMBDA, "SqsParameters": {"MessageGroupId": "g"}},
            id="sqs parameters on another target",
        ),
        pytest.param(
            {
                "Arn": _arn("events", "api-destination/d/1234"),
                "RoleArn": ROLE,
                "HttpParameters": {"HeaderParameters": {"X-A": "v"}},
            },
            id="http parameters on an api destination",
        ),
        pytest.param(
            {
                "Arn": _arn("redshift-serverless", "workgroup/w"),
                "RoleArn": ROLE,
                "RedshiftDataParameters": {"Database": "db", "Sqls": ["select 1"]},
            },
            id="redshift serverless",
        ),
        pytest.param(_batch(ArrayProperties={"Size": 2}), id="smallest array"),
        pytest.param(_batch(ArrayProperties={"Size": 10000}), id="largest array"),
        pytest.param(_batch(RetryStrategy={"Attempts": 10}), id="most attempts"),
        pytest.param(_redshift(DbUser="u", Sql="select 1", Sqls=[]), id="sql and empty sqls"),
        pytest.param(_http("X-A,b*"), id="header name"),
        pytest.param(_http("a" * 512), id="longest header name"),
        pytest.param(_sqs("g" * 100), id="longest message group"),
        pytest.param({"Arn": LAMBDA, "Input": "{}"}, id="input"),
        pytest.param({"Arn": LAMBDA, "InputPath": "$.detail"}, id="input path"),
        pytest.param({"Arn": LAMBDA, "Input": "", "InputPath": "$.detail"}, id="empty input"),
        pytest.param({"Arn": LAMBDA, "Input": "{}", "InputPath": ""}, id="empty input path"),
        pytest.param(
            {"Arn": LAMBDA, "Input": "", "InputTransformer": {"InputTemplate": '"x"'}},
            id="empty input beside a transformer",
        ),
        pytest.param(
            {"Arn": LAMBDA, "InputPath": "", "InputTransformer": {"InputTemplate": '"x"'}},
            id="empty input path beside a transformer",
        ),
        pytest.param(
            {"Arn": LAMBDA, "InputTransformer": {"InputTemplate": '"x"'}}, id="input transformer"
        ),
    ],
)
def test_target_valid(rule, target):
    assert _errors(rule, _rule(target)) == []


@pytest.mark.parametrize(
    "target",
    [
        # Provided Arn is not in correct format.
        pytest.param({"Arn": "my-function"}, id="target name"),
        pytest.param({"Arn": "arn:aws:lambda"}, id="short target arn"),
        pytest.param({"Arn": " " + LAMBDA}, id="leading space in target arn"),
        pytest.param({"Arn": LAMBDA.replace("arn:", "ARN:")}, id="upper-case target arn"),
        # Parameter(s) <block> not supported for target: t0.
        pytest.param(
            {"Arn": LAMBDA, "AppSyncParameters": {"GraphQLOperation": "mutation M{a}"}},
            id="appsync parameters on lambda",
        ),
        pytest.param({"Arn": LAMBDA, "BatchParameters": JOB}, id="batch parameters on lambda"),
        pytest.param({"Arn": LAMBDA, "EcsParameters": ECS}, id="ecs parameters on lambda"),
        pytest.param(
            {"Arn": LAMBDA, "HttpParameters": {"HeaderParameters": {"X-A": "v"}}},
            id="http parameters on lambda",
        ),
        pytest.param(
            {"Arn": LAMBDA, "KinesisParameters": {"PartitionKeyPath": "$.id"}},
            id="kinesis parameters on lambda",
        ),
        pytest.param(
            {"Arn": LAMBDA, "RedshiftDataParameters": SQL}, id="redshift parameters on lambda"
        ),
        pytest.param(
            {"Arn": LAMBDA, "RunCommandParameters": RUN}, id="run command parameters on lambda"
        ),
        pytest.param(
            {"Arn": LAMBDA, "SageMakerPipelineParameters": PIPELINE},
            id="pipeline parameters on lambda",
        ),
        pytest.param(
            {"Arn": LAMBDA, "SageMakerPipelineParameters": {"PipelineParameterList": []}},
            id="empty pipeline parameter list on lambda",
        ),
        pytest.param({"Arn": LAMBDA, "HttpParameters": {}}, id="empty http parameters on lambda"),
        *[
            pytest.param({"Arn": _arn("sqs", "q"), name: block}, id=f"{name} on a queue")
            for name, block in (
                ("AppSyncParameters", {"GraphQLOperation": "mutation M{a}"}),
                ("BatchParameters", JOB),
                ("EcsParameters", ECS),
                ("HttpParameters", {}),
                ("KinesisParameters", {"PartitionKeyPath": "$.id"}),
                ("RedshiftDataParameters", SQL),
                ("RunCommandParameters", RUN),
                ("SageMakerPipelineParameters", PIPELINE),
            )
        ],
        # Parameter(s) <block> must be specified for target: t0.
        pytest.param({"Arn": _arn("batch", "job-queue/q"), "RoleArn": ROLE}, id="batch without"),
        pytest.param({"Arn": _arn("ecs", "cluster/c"), "RoleArn": ROLE}, id="ecs without"),
        pytest.param({"Arn": _arn("sqs", "q.fifo")}, id="fifo queue without"),
        # sns is not supported as a dead letter resource.
        pytest.param(_dlq(_arn("sns", "t")), id="topic as dead-letter queue"),
        # lambda is not supported as a dead letter resource.
        pytest.param(_dlq(LAMBDA), id="function as dead-letter queue"),
        # Parameter my-dlq is not valid. Reason: Provided Arn is not in correct format.
        pytest.param(_dlq("my-dlq"), id="dead-letter queue name"),
        # Parameter null is not valid. Reason: Provided Arn is not in correct format.
        pytest.param({"Arn": LAMBDA, "DeadLetterConfig": {}}, id="empty dead-letter config"),
        # Parameter ArrayProperties is not valid. Reason: Size must be in between 2 and 10000.
        pytest.param(_batch(ArrayProperties={"Size": 0}), id="array of none"),
        pytest.param(_batch(ArrayProperties={"Size": 1}), id="array of one"),
        pytest.param(_batch(ArrayProperties={"Size": 10001}), id="array too large"),
        # Parameter RetryStrategy is not valid. Reason: Attempts must be in between 1 and 10.
        pytest.param(_batch(RetryStrategy={"Attempts": 11}), id="too many attempts"),
        pytest.param(_batch(RetryStrategy={}), id="no attempts"),
        # Either RedshiftDataParameters.sql or RedshiftDataParameters.sqls
        pytest.param(_redshift(Sql="select 1", Sqls=["select 1"]), id="sql and sqls"),
        # Either RedshiftDataParameters.dBUser or RedshiftDataParameters.secretsManagerArn
        # could be provided, but not both.
        pytest.param(
            _redshift(DbUser="u", SecretManagerArn=_arn("secretsmanager", "secret:s"), Sql="s"),
            id="user and secret",
        ),
        # Map keys must satisfy constraint: [Member must have length less than or equal to 512, ...]
        pytest.param(_http("X Source"), id="header name with a space"),
        pytest.param(_http("a" * 513), id="header name too long"),
        # Member must have length less than or equal to 100
        pytest.param(_sqs("g" * 101), id="message group too long"),
        # Only one of Input, InputPath, or InputTransformer must be provided for target t0.
        pytest.param({"Arn": LAMBDA, "Input": "{}", "InputPath": "$"}, id="input and path"),
        pytest.param(
            {"Arn": LAMBDA, "Input": "{}", "InputTransformer": {"InputTemplate": '"x"'}},
            id="input and transformer",
        ),
        pytest.param(
            {"Arn": LAMBDA, "InputPath": "$", "InputTransformer": {"InputTemplate": '"x"'}},
            id="path and transformer",
        ),
    ],
)
def test_target_invalid(rule, target):
    assert _errors(rule, _rule(target))


def test_arn_conditions_ignore_references():
    # cfn-lint checks no pattern on a dynamic reference, so a condition that only asks for a
    # matching Arn would hold for every such target. Each condition must need a failed pattern.
    patches = {p["path"]: p["value"] for p in _load_manual("aws_events_rule")}
    items = patches["/allOf"][0]["then"]["properties"]["Targets"]["items"]
    conditions = [items["if"], *(s["if"] for s in patches["/definitions/Target/allOf"])]
    assert not any("Arn" in c.get("properties", {}) for c in conditions)
    assert sum("Arn" in c.get("not", {}).get("properties", {}) for c in conditions) == 5


def test_target_ids_are_unique():
    # Parameter targets is not valid. Reason: More than one target with Id 'same' is provided.
    patches = {p["path"]: p["value"] for p in _load_manual("aws_events_rule")}
    assert patches["/properties/Targets/uniqueKeys"] == ["Id"]
