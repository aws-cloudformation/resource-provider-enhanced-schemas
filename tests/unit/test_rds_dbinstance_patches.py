"""Manual patch constraints on AWS::RDS::DBInstance."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, Draft202012Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(
    Draft7Validator,
    {
        "pattern": _regex_pattern,
        "dependentRequired": Draft202012Validator.VALIDATORS["dependentRequired"],
    },
)

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "AvailabilityZone": {"type": "string"},
        "CharacterSetName": {"type": "string"},
        "DBClusterIdentifier": {"type": "string"},
        "DBName": {"type": "string"},
        "DBSnapshotIdentifier": {"type": "string"},
        "Domain": {"type": "string"},
        "DomainAuthSecretArn": {"type": "string"},
        "DomainDnsIps": {"type": "array", "items": {"type": "string"}},
        "DomainFqdn": {"type": "string"},
        "DomainIAMRoleName": {"type": "string"},
        "DomainOu": {"type": "string"},
        "EnableIAMDatabaseAuthentication": {"type": "boolean"},
        "EnablePerformanceInsights": {"type": "boolean"},
        "Engine": {"type": "string"},
        "Iops": {"type": "integer"},
        "LicenseModel": {"type": "string"},
        "ManageMasterUserPassword": {"type": "boolean"},
        "MasterUserPassword": {"type": "string"},
        "MasterUsername": {"type": "string"},
        "MonitoringInterval": {"type": "integer"},
        "MonitoringRoleArn": {"type": "string"},
        "MultiAZ": {"type": "boolean"},
        "PerformanceInsightsRetentionPeriod": {"type": "integer"},
        "Port": {"type": "string", "pattern": "^\\d*$"},
        "PreferredBackupWindow": {"type": "string"},
        "PromotionTier": {"type": "integer"},
        "SourceDBInstanceIdentifier": {"type": "string"},
        "StorageThroughput": {"type": "integer"},
        "StorageType": {"type": "string"},
        "Timezone": {"type": "string"},
    },
}

ROLE = "arn:aws:iam::123456789012:role/monitoring"


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual("aws_rds_dbinstance"))
    return Validator(translate_custom_keywords(patched))


def _db(**props):
    return {"Engine": "postgres", **props}


@pytest.mark.parametrize(
    "props",
    [
        {},
        # Port: 1150-65535, as a string or as a number
        {"Port": "1150"},
        {"Port": "65535"},
        {"Port": "5432"},
        {"Port": ""},
        {"Port": "+5432"},
        {"Port": "05432"},
        {"Engine": "sqlserver-ex", "Port": "1433"},
        {"Engine": "mysql", "Port": "3389"},
        # MonitoringInterval
        {"MonitoringInterval": 0},
        {"MonitoringInterval": 60, "MonitoringRoleArn": ROLE},
        # PreferredBackupWindow
        {"PreferredBackupWindow": "03:00-03:30"},
        {"PreferredBackupWindow": "23:30-00:00"},
        {"PreferredBackupWindow": "3:00-4:00"},
        # StorageThroughput
        {"StorageType": "gp3", "StorageThroughput": 4000},
        {"StorageThroughput": 500},
        # MasterUserPassword
        {"MasterUserPassword": "abcdefgh"},
        {"MasterUserPassword": "Passw0rd#2026!"},
        {"MasterUserPassword": ""},
        {"Engine": "mysql", "MasterUserPassword": "a" * 41},
        {"Engine": "mysql", "MasterUserPassword": "abc@defgh"},
        {"MasterUserPassword": "a" * 128},
        # MasterUsername
        {"MasterUsername": "a" * 63},
        {"Engine": "mysql", "MasterUsername": "a" * 64},
        {"MasterUsername": "admin_user"},
        # ManageMasterUserPassword and MultiAZ only exclude when true
        {"ManageMasterUserPassword": True},
        {"ManageMasterUserPassword": False, "MasterUserPassword": "abcdefgh"},
        {"MultiAZ": True},
        {"MultiAZ": False, "AvailabilityZone": "us-east-1a"},
        # Performance Insights
        {"EnablePerformanceInsights": True, "PerformanceInsightsRetentionPeriod": 7},
        {"DBClusterIdentifier": "c", "PerformanceInsightsRetentionPeriod": 7},
        # Iops with provisioned IOPS storage, and restores that inherit it
        {"StorageType": "io1", "Iops": 3000},
        {"StorageType": "io2", "DBSnapshotIdentifier": "snap"},
        {"StorageType": "io2", "SourceDBInstanceIdentifier": "source"},
        {"StorageType": "gp3"},
        # Active Directory
        {"Domain": "d-1234567890", "DomainIAMRoleName": "role"},
        {
            "Domain": "",
            "DomainFqdn": "corp.example.com",
            "DomainOu": "OU=x",
            "DomainAuthSecretArn": "arn",
            "DomainDnsIps": ["10.0.0.1", "10.0.0.2"],
        },
        {"Domain": "d-1234567890", "DomainIAMRoleName": "role", "DomainFqdn": ""},
        {"DomainDnsIps": []},
        # PromotionTier on a cluster member
        {"DBClusterIdentifier": "c", "PromotionTier": 3},
        # Engine-specific settings on their own engines
        {"Engine": "oracle-ee", "CharacterSetName": "AL32UTF8"},
        {"Engine": "sqlserver-ex", "Timezone": "UTC"},
        {"LicenseModel": "postgresql-license"},
        {"Engine": "mysql", "Domain": "d-1234567890", "DomainIAMRoleName": "role"},
        {"DBName": "benchdb"},
        {"DBName": "bench_db"},
        {"Engine": "mysql", "DBName": "1abc"},
        {"Engine": "sqlserver-ex", "EnableIAMDatabaseAuthentication": False},
        {"Engine": "mysql", "EnableIAMDatabaseAuthentication": True},
        # A mixed-case engine name is not matched
        {"Engine": "Postgres", "Timezone": "UTC"},
    ],
)
def test_accepts(validator, props):
    assert list(validator.iter_errors(_db(**props))) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid endpoint port 1149. Valid range is: 1150-65535
        {"Port": "1149"},
        {"Port": "65536"},
        {"Port": "0"},
        # Port 3389 is reserved for this configuration.
        {"Engine": "sqlserver-ex", "Port": "3389"},
        {"Engine": "sqlserver-se", "Port": "49152"},
        {"Engine": "sqlserver-web", "Port": "+3389"},
        {"Port": "+1149"},
        {"Port": "5432.0"},
        # Invalid monitoring interval, please enter a value in [0, 1, 5, 10, 15, 30, 60]
        {"MonitoringInterval": 45, "MonitoringRoleArn": ROLE},
        # A MonitoringRoleARN value is required if you specify a MonitoringInterval value other than 0.
        {"MonitoringInterval": 60},
        # Invalid backup window time '3am' specified. Should be specified as a time hh24:mi
        {"PreferredBackupWindow": "3am-4am"},
        {"PreferredBackupWindow": "03:00"},
        # Invalid storage throughput value for engine name postgres and storage type gp3: 4001
        {"StorageType": "gp3", "StorageThroughput": 4001},
        # You can't specify storage throughput for storage type gp2.
        {"StorageType": "gp2", "StorageThroughput": 200},
        # The domain must have exactly two DNS endpoints
        {"DomainDnsIps": ["10.0.0.1"]},
        {"DomainDnsIps": ["10.0.0.1", "10.0.0.2", "10.0.0.3"]},
        # ... not a valid password because it is shorter than 8 characters.
        {"MasterUserPassword": "abcdefg"},
        # Only printable ASCII characters besides '/', '@', '"', ' ' may be used.
        {"MasterUserPassword": "abc defgh"},
        {"MasterUserPassword": "abc/defgh"},
        {"MasterUserPassword": "abc@defgh"},
        {"MasterUserPassword": 'abc"defgh'},
        # ... not a valid password because it is longer than 41 characters.
        {"Engine": "mysql", "MasterUserPassword": "a" * 42},
        # MasterUsername rdsadmin cannot be used as it is a reserved word used by the engine
        {"MasterUsername": "rdsadmin"},
        # Invalid master user name
        {"MasterUsername": "a" * 64},
        # MasterUserPassword and ManageMasterUserPassword are mutually exclusive.
        {"ManageMasterUserPassword": True, "MasterUserPassword": "abcdefgh"},
        # Requesting a specific availability zone is not valid for Multi-AZ instances.
        {"MultiAZ": True, "AvailabilityZone": "us-east-1a"},
        # To enable Performance Insights, EnablePerformanceInsights must be set to 'true'
        {"PerformanceInsightsRetentionPeriod": 7},
        {"EnablePerformanceInsights": False, "PerformanceInsightsRetentionPeriod": 7},
        # The storage type io1 requires iops to be specified.
        {"StorageType": "io1"},
        {"StorageType": "io2"},
        # IAM role provided is not valid ...
        {"Domain": "d-1234567890"},
        # Specify the parameters for either AWS Managed Active Directory or self-managed ...
        {"Domain": "d-1234567890", "DomainIAMRoleName": "role", "DomainFqdn": "corp.example.com"},
        # Ensure all of the self-managed Active Directory parameters have been passed in.
        {"DomainFqdn": "corp.example.com", "DomainDnsIps": ["10.0.0.1", "10.0.0.2"]},
        # You cannot set the promotion tier for a DB instance that is not part of an DB Cluster.
        {"PromotionTier": 3},
        # You tried to modify the character set, which isn't supported ... postgres.
        {"CharacterSetName": "AL32UTF8"},
        # You can't specify a time zone when you create a DB instance running postgres.
        {"Timezone": "UTC"},
        # Invalid license model 'bring-your-own-license' for engine 'postgres'.
        {"LicenseModel": "bring-your-own-license"},
        # DBName must begin with a letter ...
        {"DBName": "1abc"},
        # Domain is not supported for the requested engine mariadb
        {"Engine": "mariadb", "Domain": "d-1234567890", "DomainIAMRoleName": "role"},
        # DBName must be null for engine: sqlserver-ex
        {"Engine": "sqlserver-ex", "DBName": "mydb"},
        # IAM Database Authentication is not supported for this configuration.
        {"Engine": "sqlserver-ex", "EnableIAMDatabaseAuthentication": True},
    ],
)
def test_rejects(validator, props):
    assert list(validator.iter_errors(_db(**props))) != []
