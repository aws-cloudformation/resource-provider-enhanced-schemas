"""Manual patch constraints on AWS::ECS::TaskDefinition."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, ValidationError, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import EXTENSIONS_DIR, _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}
_OBJ = {"type": "object"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "ContainerDefinitions": _list(_ref("ContainerDefinition")),
        "Cpu": _STR,
        "EphemeralStorage": _ref("EphemeralStorage"),
        "ExecutionRoleArn": _STR,
        "Family": _STR,
        "InferenceAccelerators": _list(_OBJ),
        "IpcMode": _STR,
        "Memory": _STR,
        "NetworkMode": _STR,
        "PidMode": _STR,
        "ProxyConfiguration": _ref("ProxyConfiguration"),
        "RequiresCompatibilities": _list(_STR),
        "RuntimePlatform": _obj(CpuArchitecture=_STR, OperatingSystemFamily=_STR),
        "TrustedExecutionConfiguration": _ref("TrustedExecutionConfiguration"),
        "Volumes": _list(_ref("Volume")),
    },
    "definitions": {
        "ContainerDefinition": _obj(
            Cpu=_INT,
            DisableNetworking=_BOOL,
            DnsServers=_list(_STR),
            DockerSecurityOptions=_list(_STR),
            EnvironmentFiles=_list(_ref("EnvironmentFile")),
            ExtraHosts=_list(_OBJ),
            FirelensConfiguration=_OBJ,
            HealthCheck=_ref("HealthCheck"),
            Hostname=_STR,
            Image=_STR,
            Links=_list(_STR),
            LinuxParameters=_obj(
                Capabilities=_obj(Add=_list(_STR), Drop=_list(_STR)),
                Devices=_list(_OBJ),
                InitProcessEnabled=_BOOL,
                MaxSwap=_INT,
                SharedMemorySize=_INT,
                Swappiness=_INT,
            ),
            LogConfiguration=_obj(LogDriver=_STR, Options=_OBJ),
            Memory=_INT,
            MemoryReservation=_INT,
            MountPoints=_list(_OBJ),
            Name=_STR,
            PortMappings=_list(_ref("PortMapping")),
            Privileged=_BOOL,
            ResourceRequirements=_list(_obj(SharingStrategy=_OBJ, Type=_STR, Value=_STR)),
            RestartPolicy=_ref("RestartPolicy"),
        ),
        "EFSVolumeConfiguration": _obj(
            AuthorizationConfig=_obj(AccessPointId=_STR, IAM=_STR),
            FilesystemId=_STR,
            RootDirectory=_STR,
            TransitEncryption=_STR,
            TransitEncryptionPort=_INT,
        ),
        "EnvironmentFile": _obj(Type=_STR, Value=_STR),
        "EphemeralStorage": _obj(SizeInGiB=_INT),
        "HealthCheck": _obj(
            Command=_list(_STR), Interval=_INT, Retries=_INT, StartPeriod=_INT, Timeout=_INT
        ),
        "KeyValuePair": _obj(Name=_STR, Value=_STR),
        "PortMapping": _obj(ContainerPort=_INT, ContainerPortRange=_STR, HostPort=_INT),
        "ProxyConfiguration": _obj(
            ContainerName=_STR,
            ProxyConfigurationProperties=_list(_ref("KeyValuePair")),
            Type=_STR,
        ),
        "RestartPolicy": _obj(Enabled=_BOOL, RestartAttemptPeriod=_INT),
        "TrustedExecutionConfiguration": _obj(AttestationPolicy=_STR, IsolationMode=_STR),
        "Volume": _obj(
            DockerVolumeConfiguration=_OBJ,
            EFSVolumeConfiguration=_ref("EFSVolumeConfiguration"),
            Host=_obj(SourcePath=_STR),
            Name=_STR,
        ),
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual("aws_ecs_taskdefinition"))
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "td",
    [
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
            },
            id="fargate ok",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128}
                ],
            },
            id="ec2 ok",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128}
                ],
                "Family": "my_family-1",
            },
            id="family ok",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                    }
                ],
            },
            id="name -a 255",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 1,
                        "Cpu": 0,
                    }
                ],
            },
            id="mem 1 cpu 0",
        ),
        pytest.param(
            {
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MemoryReservation": 128,
                    }
                ]
            },
            id="memres only",
        ),
        pytest.param(
            {
                "Memory": "512",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
            },
            id="task mem only",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "HealthCheck": {"Command": ["CMD-SHELL", "exit 0"], "Interval": 300},
                    }
                ],
            },
            id="hc interval 300",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "HealthCheck": {
                            "Command": ["CMD-SHELL", "exit 0"],
                            "Timeout": 60,
                            "Interval": 300,
                            "Retries": 10,
                            "StartPeriod": 300,
                        },
                    }
                ],
            },
            id="hc timeout 60",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "RestartPolicy": {"Enabled": True, "RestartAttemptPeriod": 60},
                    }
                ],
            },
            id="restart 60",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "EnvironmentFiles": [
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/0.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/1.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/2.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/3.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/4.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/5.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/6.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/7.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/8.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/9.env"},
                        ],
                    }
                ],
            },
            id="envfiles 10",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "EphemeralStorage": {"SizeInGiB": 21},
            },
            id="eph 21",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2", "FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "EphemeralStorage": {"SizeInGiB": 30},
            },
            id="eph ec2+fargate",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "LogConfiguration": {
                            "LogDriver": "awslogs",
                            "Options": {
                                "awslogs-group": "/pf",
                                "awslogs-region": "us-east-1",
                                "awslogs-stream-prefix": "a",
                            },
                        },
                    }
                ],
            },
            id="prefix ok",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "LogConfiguration": {
                            "LogDriver": "awslogs",
                            "Options": {"awslogs-group": "/pf", "awslogs-region": "us-east-1"},
                        },
                    }
                ],
            },
            id="ec2 no prefix",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LogConfiguration": {
                            "LogDriver": "awslogs",
                            "Options": {
                                "awslogs-group": "/pf",
                                "awslogs-region": "us-east-1",
                                "awslogs-stream-prefix": "pf",
                            },
                        },
                    }
                ],
            },
            id="fargate awslogs role",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
            },
            id="fargate no logs no role",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LinuxParameters": {"InitProcessEnabled": True},
                    }
                ],
            },
            id="fargate init",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "LinuxParameters": {
                            "SharedMemorySize": 64,
                            "MaxSwap": 128,
                            "Swappiness": 10,
                            "Devices": [{"HostPath": "/dev/null"}],
                        },
                    }
                ],
            },
            id="ec2 shm",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LinuxParameters": {
                            "Capabilities": {"Add": ["SYS_PTRACE"], "Drop": ["ALL"]}
                        },
                    }
                ],
            },
            id="fargate cap SYS_PTRACE",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Privileged": False,
                    }
                ],
            },
            id="fargate privileged false",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "ResourceRequirements": [{"Type": "GPU", "Value": "1"}],
                    }
                ],
            },
            id="ec2 gpu",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [{"Name": "v"}],
            },
            id="fargate bind vol",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "PidMode": "task",
            },
            id="fargate pid task",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "1024",
                "Memory": "2048",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "RuntimePlatform": {
                    "OperatingSystemFamily": "WINDOWS_SERVER_2019_CORE",
                    "CpuArchitecture": "X86_64",
                },
            },
            id="fargate win 1024",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "RuntimePlatform": {"OperatingSystemFamily": "LINUX"},
            },
            id="fargate linux 256",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "DnsServers": []}
                ],
            },
            id="awsvpc dns empty",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "Hostname": "h",
                        "Links": ["side"],
                        "DnsServers": ["10.0.0.2"],
                    },
                    {"Name": "side", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128},
                ],
                "NetworkMode": "bridge",
            },
            id="bridge hostname",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "PortMappings": [],
                    }
                ],
                "NetworkMode": "none",
            },
            id="none ports empty",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "PortMappings": [{"ContainerPortRange": "8080-8090"}],
                    }
                ],
            },
            id="range only",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [
                    {
                        "Name": "v",
                        "EFSVolumeConfiguration": {
                            "FilesystemId": "fs-1",
                            "RootDirectory": "/",
                            "TransitEncryption": "ENABLED",
                            "AuthorizationConfig": {"AccessPointId": "fsap-1"},
                        },
                    }
                ],
            },
            id="efs ap slash",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [
                    {
                        "Name": "v",
                        "EFSVolumeConfiguration": {
                            "FilesystemId": "fs-1",
                            "TransitEncryption": "ENABLED",
                            "AuthorizationConfig": {"IAM": "ENABLED"},
                        },
                    }
                ],
            },
            id="efs iam tls",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 512},
                    {"Name": "envoy", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 256},
                ],
                "NetworkMode": "awsvpc",
                "ProxyConfiguration": {
                    "Type": "APPMESH",
                    "ContainerName": "envoy",
                    "ProxyConfigurationProperties": [
                        {"Name": "IgnoredUID", "Value": "1337"},
                        {"Name": "ProxyIngressPort", "Value": "15000"},
                        {"Name": "ProxyEgressPort", "Value": "15001"},
                        {"Name": "AppPorts", "Value": "80"},
                    ],
                },
            },
            id="proxy awsvpc",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 512},
                    {"Name": "envoy", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 256},
                ],
                "NetworkMode": "awsvpc",
                "ProxyConfiguration": {
                    "Type": "APPMESH",
                    "ContainerName": "envoy",
                    "ProxyConfigurationProperties": [
                        {"Name": "IgnoredGID", "Value": "1337"},
                        {"Name": "ProxyIngressPort", "Value": "15000"},
                        {"Name": "ProxyEgressPort", "Value": "15001"},
                        {"Name": "AppPorts", "Value": "80"},
                    ],
                },
            },
            id="proxy gid",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LogConfiguration": {
                            "LogDriver": "awsfirelens",
                            "Options": {"Name": "cloudwatch"},
                        },
                    },
                    {
                        "Name": "log_router",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "FirelensConfiguration": {"Type": "fluentbit"},
                    },
                ],
            },
            id="firelens router",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "c0",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "ResourceRequirements": [
                            {"Type": "GPU", "SharingStrategy": {"NvidiaMps": {"Memory": 2000}}}
                        ],
                    },
                    {
                        "Name": "c1",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "ResourceRequirements": [
                            {"Type": "GPU", "SharingStrategy": {"NvidiaMps": {"Memory": 2000}}}
                        ],
                    },
                ],
            },
            id="gpu both sharing",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["MANAGED_INSTANCES"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "TrustedExecutionConfiguration": {"IsolationMode": "ISOLATED_SANDBOX"},
            },
            id="isolated mi",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["MANAGED_INSTANCES"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "TrustedExecutionConfiguration": {
                    "IsolationMode": "CONFIDENTIAL_SANDBOX",
                    "AttestationPolicy": "e30=",
                },
            },
            id="confidential attestation",
        ),
        # Still rolling out, so both are cfn-lint warnings (#5287 and #5288)
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "TrustedExecutionConfiguration": {"IsolationMode": "ISOLATED_SANDBOX"},
            },
            id="isolated fargate",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["MANAGED_INSTANCES"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "TrustedExecutionConfiguration": {
                    "IsolationMode": "ISOLATED_SANDBOX",
                    "AttestationPolicy": "e30=",
                },
            },
            id="isolated attestation",
        ),
    ],
)
def test_accepts(validator, td):
    assert list(validator.iter_errors(td)) == []


@pytest.mark.parametrize(
    "td",
    [
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128}
                ],
                "Family": "\u30c6\u30b9\u30c8\u7528",
            },
            id="family jp",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app.web", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128}
                ],
            },
            id="name dot",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128}
                ],
            },
            id="name empty",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                    }
                ],
            },
            id="name 256",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [{"Name": "app", "Image": "", "Memory": 128}],
            },
            id="image empty",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 0}
                ],
            },
            id="mem 0",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MemoryReservation": 0,
                    }
                ],
            },
            id="memres 0",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "Cpu": -1,
                    }
                ],
            },
            id="cpu -1",
        ),
        pytest.param(
            {
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ]
            },
            id="no mem anywhere",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "HealthCheck": {"Command": ["CMD-SHELL", "exit 0"], "Interval": 301},
                    }
                ],
            },
            id="hc interval 301",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "HealthCheck": {"Command": ["CMD-SHELL", "exit 0"], "Retries": 11},
                    }
                ],
            },
            id="hc retries 11",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "HealthCheck": {"Command": ["CMD-SHELL", "exit 0"], "StartPeriod": 301},
                    }
                ],
            },
            id="hc start 301",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "HealthCheck": {"Command": ["CMD-SHELL", "exit 0"], "Timeout": 61},
                    }
                ],
            },
            id="hc timeout 61",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "RestartPolicy": {"Enabled": True, "RestartAttemptPeriod": 59},
                    }
                ],
            },
            id="restart 59",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "RestartPolicy": {"Enabled": True, "RestartAttemptPeriod": 1801},
                    }
                ],
            },
            id="restart 1801",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "EnvironmentFiles": [
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/0.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/1.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/2.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/3.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/4.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/5.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/6.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/7.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/8.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/9.env"},
                            {"Type": "s3", "Value": "arn:aws:s3:::pf/10.env"},
                        ],
                    }
                ],
            },
            id="envfiles 11",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "EnvironmentFiles": [{"Type": "s3", "Value": "pf-bucket/env.env"}],
                    }
                ],
            },
            id="envfile not arn",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "EphemeralStorage": {"SizeInGiB": 20},
            },
            id="eph 20",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "EphemeralStorage": {"SizeInGiB": 201},
            },
            id="eph 201",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128}
                ],
                "EphemeralStorage": {"SizeInGiB": 30},
            },
            id="eph ec2",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "LogConfiguration": {
                            "LogDriver": "awslogs",
                            "Options": {
                                "awslogs-group": "/pf",
                                "awslogs-region": "us-east-1",
                                "awslogs-stream-prefix": " ",
                            },
                        },
                    }
                ],
            },
            id="prefix blank",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "LogConfiguration": {
                            "LogDriver": "awslogs",
                            "Options": {
                                "awslogs-group": "/pf",
                                "awslogs-region": "us-east-1",
                                "awslogs-stream-prefix": "",
                            },
                        },
                    }
                ],
            },
            id="prefix empty",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LogConfiguration": {
                            "LogDriver": "awslogs",
                            "Options": {"awslogs-group": "/pf", "awslogs-region": "us-east-1"},
                        },
                    }
                ],
            },
            id="fargate no prefix",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LogConfiguration": {
                            "LogDriver": "awslogs",
                            "Options": {
                                "awslogs-group": "/pf",
                                "awslogs-region": "us-east-1",
                                "awslogs-stream-prefix": "pf",
                            },
                        },
                    }
                ],
            },
            id="fargate awslogs no role",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LinuxParameters": {"Devices": [{"HostPath": "/dev/null"}]},
                    }
                ],
            },
            id="fargate devices",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LinuxParameters": {"MaxSwap": 128, "Swappiness": 60},
                    }
                ],
            },
            id="fargate maxswap",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LinuxParameters": {"InitProcessEnabled": True, "Swappiness": 0},
                    }
                ],
            },
            id="fargate swappiness",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LinuxParameters": {"SharedMemorySize": 64},
                    }
                ],
            },
            id="fargate shm",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LinuxParameters": {"Capabilities": {"Add": ["NET_ADMIN"]}},
                    }
                ],
            },
            id="fargate cap NET_ADMIN",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "DockerSecurityOptions": ["label:user:me"],
                    }
                ],
            },
            id="fargate dso",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Privileged": True,
                    }
                ],
            },
            id="fargate privileged",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "ResourceRequirements": [{"Type": "GPU", "Value": "1"}],
                    }
                ],
            },
            id="fargate gpu",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [
                    {"Name": "v", "DockerVolumeConfiguration": {"Scope": "task", "Driver": "local"}}
                ],
            },
            id="fargate docker vol",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [{"Name": "v", "Host": {"SourcePath": "/data"}}],
            },
            id="fargate host path",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "IpcMode": "host",
            },
            id="fargate ipc",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "PidMode": "host",
            },
            id="fargate pid host",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "InferenceAccelerators": [{"DeviceName": "d1", "DeviceType": "eia2.medium"}],
            },
            id="fargate eia",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "512",
                "Memory": "2048",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "RuntimePlatform": {
                    "OperatingSystemFamily": "WINDOWS_SERVER_2019_CORE",
                    "CpuArchitecture": "X86_64",
                },
            },
            id="fargate win 512",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": ".5 vCPU",
                "Memory": "2GB",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest"}
                ],
                "RuntimePlatform": {"OperatingSystemFamily": "WINDOWS_SERVER_2019_CORE"},
            },
            id="fargate win .5 vCPU",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "ExtraHosts": [{"Hostname": "h", "IpAddress": "10.0.0.1"}],
                    }
                ],
            },
            id="awsvpc extra hosts",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Hostname": "myhost",
                    }
                ],
            },
            id="awsvpc hostname",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Links": ["side"],
                    },
                    {"Name": "side", "Image": "public.ecr.aws/nginx/nginx:latest"},
                ],
            },
            id="awsvpc links",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "DnsServers": ["10.0.0.2"],
                    }
                ],
            },
            id="awsvpc dns",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "DisableNetworking": True,
                    }
                ],
            },
            id="awsvpc disable net",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "PortMappings": [{"ContainerPort": 80}],
                    }
                ],
                "NetworkMode": "none",
            },
            id="none ports",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "PortMappings": [{"ContainerPortRange": "8080-8090", "HostPort": 8080}],
                    }
                ],
            },
            id="range + host",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "PortMappings": [
                            {"ContainerPortRange": "8080-8090", "ContainerPort": 8080}
                        ],
                    }
                ],
            },
            id="range + container",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [
                    {
                        "Name": "v",
                        "EFSVolumeConfiguration": {
                            "FilesystemId": "fs-1",
                            "RootDirectory": "/data",
                            "TransitEncryption": "ENABLED",
                            "AuthorizationConfig": {"AccessPointId": "fsap-1"},
                        },
                    }
                ],
            },
            id="efs ap root",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [
                    {
                        "Name": "v",
                        "EFSVolumeConfiguration": {
                            "FilesystemId": "fs-1",
                            "AuthorizationConfig": {"IAM": "ENABLED"},
                        },
                    }
                ],
            },
            id="efs iam no tls",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [
                    {
                        "Name": "v",
                        "EFSVolumeConfiguration": {
                            "FilesystemId": "fs-1",
                            "TransitEncryptionPort": 2049,
                        },
                    }
                ],
            },
            id="efs port no tls",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "MountPoints": [{"SourceVolume": "v", "ContainerPath": "/d"}],
                    }
                ],
                "Volumes": [
                    {
                        "Name": "v",
                        "EFSVolumeConfiguration": {
                            "FilesystemId": "fs-1",
                            "TransitEncryptionPort": 2049,
                            "TransitEncryption": "DISABLED",
                        },
                    }
                ],
            },
            id="efs port tls disabled",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 512},
                    {"Name": "envoy", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 256},
                ],
                "NetworkMode": "bridge",
                "ProxyConfiguration": {
                    "Type": "APPMESH",
                    "ContainerName": "envoy",
                    "ProxyConfigurationProperties": [
                        {"Name": "IgnoredUID", "Value": "1337"},
                        {"Name": "ProxyIngressPort", "Value": "15000"},
                        {"Name": "ProxyEgressPort", "Value": "15001"},
                        {"Name": "AppPorts", "Value": "80"},
                    ],
                },
            },
            id="proxy bridge",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 512},
                    {"Name": "envoy", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 256},
                ],
                "NetworkMode": "awsvpc",
                "ProxyConfiguration": {
                    "Type": "APPMESH",
                    "ContainerName": "envoy",
                    "ProxyConfigurationProperties": [{"Name": "IgnoredUID", "Value": "1337"}],
                },
            },
            id="proxy only uid",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 512},
                    {"Name": "envoy", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 256},
                ],
                "NetworkMode": "awsvpc",
                "ProxyConfiguration": {"Type": "APPMESH", "ContainerName": "envoy"},
            },
            id="proxy no props",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["FARGATE"],
                "NetworkMode": "awsvpc",
                "Cpu": "256",
                "Memory": "512",
                "ExecutionRoleArn": "arn:aws:iam::1:role/x",
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "LogConfiguration": {
                            "LogDriver": "awsfirelens",
                            "Options": {"Name": "cloudwatch"},
                        },
                    }
                ],
            },
            id="firelens no router",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "app",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "ResourceRequirements": [
                            {
                                "Type": "GPU",
                                "Value": "1",
                                "SharingStrategy": {"NvidiaMps": {"Memory": 2000}},
                            }
                        ],
                    }
                ],
            },
            id="gpu value+sharing",
        ),
        pytest.param(
            {
                "RequiresCompatibilities": ["EC2"],
                "ContainerDefinitions": [
                    {
                        "Name": "c0",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "ResourceRequirements": [
                            {"Type": "GPU", "SharingStrategy": {"NvidiaMps": {"Memory": 2000}}}
                        ],
                    },
                    {
                        "Name": "c1",
                        "Image": "public.ecr.aws/nginx/nginx:latest",
                        "Memory": 128,
                        "ResourceRequirements": [{"Type": "GPU", "Value": "1"}],
                    },
                ],
            },
            id="gpu mixed",
        ),
    ],
)
def test_rejects(validator, td):
    assert list(validator.iter_errors(td)) != []


def _unique_keys(validator, keys, instance, schema):
    if validator.is_type(instance, "array"):
        names = [tuple(item.get(key) for key in keys) for item in instance]
        if len(names) != len(set(names)):
            yield ValidationError(f"array items are not unique for keys {keys!r}")


_APP = {"Name": "app", "Image": "public.ecr.aws/nginx/nginx:latest", "Memory": 128}


@pytest.mark.parametrize(
    ("containers", "valid"),
    [
        ([_APP, {**_APP, "Name": "web"}], True),
        # The service accepts containers that are identical in full.
        ([_APP, _APP], True),
        # ... and rejects a name shared by containers with different settings.
        ([_APP, {**_APP, "Memory": 256}], False),
    ],
)
def test_container_names_are_unique_unless_identical(containers, valid):
    base = json.loads(json.dumps(BASE))
    base["properties"]["ContainerDefinitions"]["uniqueItems"] = True
    provider = EXTENSIONS_DIR.parent.joinpath(
        "providers", "aws_ecs_taskdefinition", "containerdefinitions_uniqueitems.json"
    )
    patched = apply_patches(base, json.loads(provider.read_text()))
    patched = apply_patches(patched, _load_manual("aws_ecs_taskdefinition"))
    # uniqueKeys has no Draft-7 form, so check the untranslated schema.
    checker = validators.extend(Validator, {"uniqueKeys": _unique_keys})(patched)
    assert checker.is_valid({"ContainerDefinitions": containers}) is valid
