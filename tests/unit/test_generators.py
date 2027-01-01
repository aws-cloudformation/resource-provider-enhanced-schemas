"""Tests for the schema generators and infrastructure."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from cfn_schemas.assembly import (
    apply_patches,
    assemble_schema,
    translate_custom_keywords,
    translate_patch_op,
)
from cfn_schemas.generators import GENERATORS
from cfn_schemas.generators.base import BaseGenerator
from cfn_schemas.resolver import RefResolutionError, RefResolver
from cfn_schemas.utils.partitions import widen_partition_patterns, widen_pattern


class TestGeneratorRegistry:
    def test_all_generators_registered(self):
        expected = {"format", "lifecycle", "manual", "sam", "schemas", "smithy"}
        assert set(GENERATORS.keys()) == expected

    def test_generators_are_base_subclasses(self):
        for name, cls in GENERATORS.items():
            assert issubclass(cls, BaseGenerator), f"{name} is not a BaseGenerator"


class TestBaseGenerator:
    def test_resource_type_to_dir(self):
        assert BaseGenerator.resource_type_to_dir("AWS::EC2::Instance") == "aws_ec2_instance"
        assert BaseGenerator.resource_type_to_dir("AWS::S3::Bucket") == "aws_s3_bucket"

    def test_write_and_read_json(self, tmp_path):
        gen = _make_generator(tmp_path)
        data = {"key": "value", "nested": {"a": 1}}
        path = tmp_path / "test.json"
        gen.write_json(path, data)
        assert gen.read_json(path) == data

    def test_write_json_creates_parents(self, tmp_path):
        gen = _make_generator(tmp_path)
        path = tmp_path / "a" / "b" / "c.json"
        gen.write_json(path, {"x": 1})
        assert path.exists()


class TestRefResolver:
    def test_resolve_ref(self):
        schema = {
            "definitions": {"Tag": {"type": "object", "properties": {"Key": {"type": "string"}}}},
            "properties": {"Tags": {"$ref": "#/definitions/Tag"}},
        }
        r = RefResolver.from_schema(schema)
        _, resolved = r.resolve("#/definitions/Tag")
        assert resolved["type"] == "object"

    def test_resolve_nested(self):
        schema = {
            "definitions": {"Inner": {"type": "string"}, "Outer": {"$ref": "#/definitions/Inner"}},
        }
        r = RefResolver.from_schema(schema)
        _, resolved = r.resolve("#/definitions/Outer")
        assert resolved == {"$ref": "#/definitions/Inner"}

    def test_resolve_missing_raises(self):
        r = RefResolver.from_schema({"properties": {}})
        with pytest.raises(RefResolutionError):
            r.resolve("#/definitions/Missing")


class TestApplyPatches:
    def test_add_property(self):
        schema = {"properties": {"Name": {"type": "string"}}}
        patches = [{"op": "add", "path": "/properties/Name/maxLength", "value": 128}]
        result = apply_patches(schema, patches)
        assert result["properties"]["Name"]["maxLength"] == 128

    def test_add_nested(self):
        schema = {"properties": {}}
        patches = [{"op": "add", "path": "/properties/Type", "value": {"type": "string"}}]
        result = apply_patches(schema, patches)
        assert result["properties"]["Type"] == {"type": "string"}

    def test_remove(self):
        schema = {"properties": {"Name": {"type": "string", "enum": ["a", "b"]}}}
        patches = [{"op": "remove", "path": "/properties/Name/enum"}]
        result = apply_patches(schema, patches)
        assert "enum" not in result["properties"]["Name"]

    def test_add_root_level(self):
        schema = {"properties": {}}
        patches = [{"op": "add", "path": "/lifecycle", "value": {"status": "shutdown"}}]
        result = apply_patches(schema, patches)
        assert result["lifecycle"]["status"] == "shutdown"


class TestAssembleSchema:
    def test_assemble_with_patches(self, tmp_path):
        base = {"typeName": "AWS::Test::Resource", "properties": {"Name": {"type": "string"}}}
        patch1 = [{"op": "add", "path": "/properties/Name/maxLength", "value": 64}]
        patch2 = [{"op": "add", "path": "/lifecycle", "value": {"status": "sunset"}}]

        p1 = tmp_path / "format.json"
        p1.write_text(json.dumps(patch1))
        p2 = tmp_path / "lifecycle.json"
        p2.write_text(json.dumps(patch2))

        result = assemble_schema(base, [p1, p2])
        assert result["properties"]["Name"]["maxLength"] == 64
        assert result["lifecycle"]["status"] == "sunset"
        # Original not mutated
        assert "maxLength" not in base["properties"]["Name"]

    def test_assemble_no_patches(self):
        base = {"typeName": "AWS::Test::Resource"}
        result = assemble_schema(base, [])
        assert result == base


class TestTranslateCustomKeywords:
    def test_dependent_required_with_other_constraints(self):
        schema = {
            "dependencies": {"A": ["C"]},
            "dependentRequired": {"A": ["B"]},
            "dependentExcluded": {"A": ["D"]},
        }
        result = translate_custom_keywords(schema)
        assert "dependentRequired" not in result
        validator = Draft7Validator(result)
        assert validator.is_valid({})
        assert validator.is_valid({"A": [], "B": 1, "C": 1})
        assert validator.is_valid({"A": [], "C": 1})
        assert not validator.is_valid({"A": 1, "B": [], "C": 1})
        assert not validator.is_valid({"A": 1, "B": 1})
        assert not validator.is_valid({"A": 1, "B": 1, "C": 1, "D": 1})

    def test_required_xor(self):
        schema = {"properties": {"A": {}, "B": {}}, "requiredXor": ["A", "B"]}
        result = translate_custom_keywords(schema)
        assert "requiredXor" not in result
        assert result["allOf"] == [{"oneOf": [{"required": ["A"], "properties": {"A": {"minItems": 1}}}, {"required": ["B"], "properties": {"B": {"minItems": 1}}}]}]

    def test_required_or(self):
        schema = {"properties": {"A": {}, "B": {}}, "requiredOr": ["A", "B"]}
        result = translate_custom_keywords(schema)
        assert "requiredOr" not in result
        assert result["allOf"] == [{"anyOf": [{"required": ["A"], "properties": {"A": {"minItems": 1}}}, {"required": ["B"], "properties": {"B": {"minItems": 1}}}]}]

    def test_dependent_excluded(self):
        schema = {"properties": {"A": {}, "B": {}}, "dependentExcluded": {"A": ["B"]}}
        result = translate_custom_keywords(schema)
        assert "dependentExcluded" not in result
        assert result["allOf"] == [
            {"allOf": [{"anyOf": [{"not": {"required": ["A"], "properties": {"A": {"minItems": 1}}}}, {"not": {"anyOf": [{"required": ["B"], "properties": {"B": {"minItems": 1}}}]}}]}]}
        ]

    def test_nested_translation(self):
        schema = {
            "properties": {"X": {"type": "string"}},
            "definitions": {"Inner": {"requiredXor": ["A", "B"]}},
        }
        result = translate_custom_keywords(schema)
        assert "requiredXor" not in result["definitions"]["Inner"]
        assert result["definitions"]["Inner"]["allOf"] == [
            {"oneOf": [{"required": ["A"], "properties": {"A": {"minItems": 1}}}, {"required": ["B"], "properties": {"B": {"minItems": 1}}}]}
        ]

    def test_preserves_existing_allof(self):
        schema = {"allOf": [{"required": ["X"]}], "requiredXor": ["A", "B"]}
        result = translate_custom_keywords(schema)
        assert len(result["allOf"]) == 2
        assert result["allOf"][0] == {"required": ["X"]}

    def test_enum_case_insensitive(self):
        schema = {"type": "string", "enumCaseInsensitive": ["KMS", "nodejs20.x"]}
        result = translate_custom_keywords(schema)
        assert "enumCaseInsensitive" not in result
        assert result["allOf"] == [{"pattern": "(?i)^(?:KMS|nodejs20\\.x)$"}]
        # the emitted pattern actually matches case-insensitively and anchors
        pattern = result["allOf"][0]["pattern"]
        assert re.match(pattern, "kms") and re.match(pattern, "NODEJS20.X")
        assert not re.match(pattern, "kms2")

    def test_leaves_annotations_alone(self):
        schema = {"lifecycle": {"status": "shutdown"}, "description": "hello"}
        result = translate_custom_keywords(schema)
        assert result["lifecycle"] == {"status": "shutdown"}
        assert result["description"] == "hello"
        assert "allOf" not in result

    def test_drops_untranslatable_keywords(self):
        schema = {"properties": {"Actions": {"type": "array", "maxUniqueItems": 5}}}
        result = translate_custom_keywords(schema)
        assert "maxUniqueItems" not in json.dumps(result)
        assert result["properties"]["Actions"]["type"] == "array"

    def test_unique_keys_becomes_unique_items(self):
        schema = {"type": "array", "uniqueKeys": ["Name"]}
        result = translate_custom_keywords(schema)
        assert "uniqueKeys" not in result
        assert result["uniqueItems"] is True

    def test_unique_keys_idempotent_with_existing_unique_items(self):
        schema = {"type": "array", "uniqueItems": True, "uniqueKeys": ["Name"]}
        result = translate_custom_keywords(schema)
        assert "uniqueKeys" not in result
        assert result["uniqueItems"] is True
        assert "allOf" not in result  # no redundant wrapper


class TestTranslatePatchOp:
    @pytest.mark.parametrize("opname", ["add", "replace"])
    def test_dependent_required_path(self, opname):
        op = {"op": opname, "path": "/definitions/X/dependentRequired", "value": {"A": ["B"]}}
        result = translate_patch_op(op)
        assert result["op"] == opname
        assert result["path"] == "/definitions/X/dependencies"

    def test_dependent_required_and_excluded_together(self):
        patches = [
            translate_patch_op(
                {"op": "add", "path": "/dependentRequired", "value": {"A": ["B", "C"]}}
            ),
            translate_patch_op({"op": "add", "path": "/dependentExcluded", "value": {"A": ["D"]}}),
        ]
        assert patches[0]["path"] != patches[1]["path"]
        schema = apply_patches({}, patches)
        Draft7Validator.check_schema(schema)
        validator = Draft7Validator(schema)
        assert validator.is_valid({"A": []})
        assert validator.is_valid({"A": [1], "B": [1], "C": False})
        assert not validator.is_valid({"A": [1], "B": [1]})
        assert not validator.is_valid({"A": [1], "B": [], "C": False})
        assert not validator.is_valid({"A": [1], "B": [1], "C": False, "D": 1})

    def test_dependent_required_in_patch_value(self):
        value = {"requiredOr": ["A", "C"], "dependentRequired": {"A": ["B"]}}
        result = translate_patch_op({"op": "add", "path": "/definitions/X", "value": value})
        validator = Draft7Validator(result["value"])
        assert validator.is_valid({"C": 1})
        assert not validator.is_valid({})
        assert not validator.is_valid({"A": 1})

    def test_required_xor_path(self):
        op = {"op": "add", "path": "/requiredXor", "value": ["A", "B"]}
        assert translate_patch_op(op) == {
            "op": "add",
            "path": "/oneOf",
            "value": [{"required": ["A"], "properties": {"A": {"minItems": 1}}}, {"required": ["B"], "properties": {"B": {"minItems": 1}}}],
        }

    def test_required_or_path(self):
        op = {"op": "add", "path": "/requiredOr", "value": ["A", "B"]}
        assert translate_patch_op(op) == {
            "op": "add",
            "path": "/anyOf",
            "value": [{"required": ["A"], "properties": {"A": {"minItems": 1}}}, {"required": ["B"], "properties": {"B": {"minItems": 1}}}],
        }

    def test_dependent_excluded_path(self):
        op = {"op": "add", "path": "/dependentExcluded", "value": {"A": ["B"]}}
        assert translate_patch_op(op) == {
            "op": "add",
            "path": "/allOf",
            "value": [{"anyOf": [{"not": {"required": ["A"], "properties": {"A": {"minItems": 1}}}}, {"not": {"anyOf": [{"required": ["B"], "properties": {"B": {"minItems": 1}}}]}}]}],
        }

    def test_enum_case_insensitive_nested_path(self):
        op = {
            "op": "add",
            "path": "/definitions/X/properties/Y/enumCaseInsensitive",
            "value": ["KMS", "nodejs20.x"],
        }
        result = translate_patch_op(op)
        assert result["path"] == "/definitions/X/properties/Y/pattern"
        assert result["value"] == "(?i)^(?:KMS|nodejs20\\.x)$"

    def test_passthrough_standard_op(self):
        op = {"op": "add", "path": "/properties/Foo/maxItems", "value": 5}
        assert translate_patch_op(op) == op

    def test_drops_max_unique_items_op(self):
        op = {"op": "add", "path": "/properties/AlarmActions/maxUniqueItems", "value": 5}
        assert translate_patch_op(op) is None

    def test_translates_unique_keys_op(self):
        op = {"op": "add", "path": "/properties/Attrs/uniqueKeys", "value": ["Name"]}
        assert translate_patch_op(op) == {
            "op": "add",
            "path": "/properties/Attrs/uniqueItems",
            "value": True,
        }

    def test_applied_standard_patch_has_no_custom_keywords(self):
        base = {"properties": {"A": {}, "B": {}}}
        raw = [{"op": "add", "path": "/requiredXor", "value": ["A", "B"]}]
        std = [translate_patch_op(o) for o in raw]
        result = apply_patches(base, std)
        assert "requiredXor" not in result
        assert result["oneOf"] == [{"required": ["A"], "properties": {"A": {"minItems": 1}}}, {"required": ["B"], "properties": {"B": {"minItems": 1}}}]


class TestLifecycleGenerator:
    def test_match_exact(self):
        from cfn_schemas.generators.lifecycle import _match_types
        types = ["AWS::QLDB::Ledger", "AWS::QLDB::Stream", "AWS::S3::Bucket"]
        assert _match_types(types, "AWS::QLDB") == ["AWS::QLDB::Ledger", "AWS::QLDB::Stream"]

    def test_match_prefix(self):
        from cfn_schemas.generators.lifecycle import _match_types
        types = ["AWS::WAF::Rule", "AWS::WAF::WebACL", "AWS::WAFRegional::Rule"]
        assert _match_types(types, "AWS::WAF::") == ["AWS::WAF::Rule", "AWS::WAF::WebACL"]

    def test_no_match(self):
        from cfn_schemas.generators.lifecycle import _match_types
        assert _match_types(["AWS::S3::Bucket"], "AWS::EC2") == []


class TestFormatGenerator:
    def test_variants_merge_not_clobber(self, tmp_path):
        """Multiple content-hashed schemas of one type must not clobber each
        other's format patches (issue #4642)."""
        from cfn_schemas.generators.format import FormatGenerator

        resources = tmp_path / "resources"
        resources.mkdir()
        # Richer variant (most regions): CertificateArn is a real property.
        (resources / "0_modern.json").write_text(
            json.dumps(
                {
                    "typeName": "AWS::CertificateManager::Certificate",
                    "primaryIdentifier": ["/properties/CertificateArn"],
                    "properties": {"CertificateArn": {"type": "string"}},
                }
            )
        )
        # Leaner variant (gov/cn/opt-in regions): no CertificateArn property.
        # Sorted-glob order puts this one last, so pre-fix it would win.
        (resources / "1_legacy.json").write_text(
            json.dumps(
                {
                    "typeName": "AWS::CertificateManager::Certificate",
                    "primaryIdentifier": ["/properties/Id"],
                    "properties": {"Id": {"type": "string"}},
                }
            )
        )

        FormatGenerator(schemas_dir=tmp_path).run()

        out = tmp_path / "patches" / "extensions" / (
            "aws_certificatemanager_certificate"
        ) / "format.json"
        paths = {p["path"] for p in json.loads(out.read_text())}
        assert "/properties/CertificateArn/format" in paths

    def _run_one(self, tmp_path, schema):
        from cfn_schemas.generators.format import FormatGenerator

        resources = tmp_path / "resources"
        resources.mkdir(exist_ok=True)
        (resources / "0.json").write_text(json.dumps(schema))
        FormatGenerator(schemas_dir=tmp_path).run()
        out = (
            tmp_path
            / "patches"
            / "extensions"
            / BaseGenerator.resource_type_to_dir(schema["typeName"])
            / "format.json"
        )
        if not out.exists():
            return {}
        return {p["path"]: p.get("value") for p in json.loads(out.read_text())}

    def test_launchtemplate_securitygroups_are_names(self, tmp_path):
        """SecurityGroups on a LaunchTemplate are names, not ids (issue #52)."""
        patches = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::EC2::LaunchTemplate",
                "properties": {},
                "definitions": {
                    "LaunchTemplateData": {
                        "type": "object",
                        "properties": {
                            "SecurityGroups": {"type": "array", "items": {"type": "string"}},
                            "SecurityGroupIds": {"type": "array", "items": {"type": "string"}},
                        },
                    }
                },
            },
        )
        sg = "/definitions/LaunchTemplateData/properties/SecurityGroups/items/format"
        ids = "/definitions/LaunchTemplateData/properties/SecurityGroupIds/items/format"
        assert patches[sg] == "AWS::EC2::SecurityGroup.Name"
        assert patches[ids] == "AWS::EC2::SecurityGroup.Id"

    def test_datasync_object_storage_bucket_name_gets_no_s3_format(self, tmp_path):
        """BucketName on a self-managed object storage server is not an S3 bucket (#163)."""
        (tmp_path / "datasync").mkdir()
        (tmp_path / "s3").mkdir()
        patches = self._run_one(
            tmp_path / "datasync",
            {
                "typeName": "AWS::DataSync::LocationObjectStorage",
                "properties": {"BucketName": {"type": "string"}},
            },
        )
        assert "/properties/BucketName/format" not in patches
        patches = self._run_one(
            tmp_path / "s3",
            {
                "typeName": "AWS::Backup::ReportPlan",
                "properties": {"S3BucketName": {"type": "string"}},
            },
        )
        assert patches["/properties/S3BucketName/format"] == "AWS::S3::Bucket.Name"

    def test_transit_gateway_route_destination_accepts_ipv4_and_ipv6(self, tmp_path):
        """A transit gateway route table holds IPv6 routes too (#165)."""
        from jsonschema import Draft7Validator, FormatChecker

        patches = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::EC2::TransitGatewayRoute",
                "properties": {"DestinationCidrBlock": {"type": "string"}},
            },
        )
        assert "/properties/DestinationCidrBlock/format" not in patches
        checker = FormatChecker()
        checker.checks("ipv4-network")(lambda v: bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+/\d+", v)))
        checker.checks("ipv6-network")(lambda v: ":" in v and "/" in v)
        validator = Draft7Validator(
            {"type": "string", "anyOf": patches["/properties/DestinationCidrBlock/anyOf"]},
            format_checker=checker,
        )
        for ok in ("10.1.0.0/16", "::/0", "2001:db8::/32"):
            assert list(validator.iter_errors(ok)) == []
        assert list(validator.iter_errors("not-a-cidr")) != []

    def test_pipes_subnets_get_no_id_format(self, tmp_path):
        """Pipes target-parameter Subnets accept dynamic $. paths (issue #51)."""
        patches = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::Pipes::Pipe",
                "properties": {},
                "definitions": {
                    "AwsVpcConfiguration": {
                        "type": "object",
                        "properties": {
                            "Subnets": {"type": "array", "items": {"type": "string"}}
                        },
                    }
                },
            },
        )
        assert not any("Subnets" in path for path in patches)

    def test_attribute_formats_added(self, tmp_path):
        """Read-only attributes that return an ARN/id get a format (issue #53)."""
        kms = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::KMS::ReplicaKey",
                "properties": {"Arn": {"type": "string"}, "KeyId": {"type": "string"}},
            },
        )
        assert kms["/properties/Arn/format"] == "AWS::KMS::Key.Arn"
        assert kms["/properties/KeyId/format"] == "AWS::KMS::Key.Id"
        sm = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::SageMaker::Domain",
                "properties": {"SecurityGroupIdForDomainBoundary": {"type": "string"}},
            },
        )
        assert sm["/properties/SecurityGroupIdForDomainBoundary/format"] == "AWS::EC2::SecurityGroup.Id"
        workspaces = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::WorkSpaces::Directory",
                "properties": {"WorkspaceSecurityGroupId": {"type": "string"}},
            },
        )
        assert workspaces["/properties/WorkspaceSecurityGroupId/format"] == "AWS::EC2::SecurityGroup.Id"
        resolver = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::Route53Resolver::ResolverEndpoint",
                "properties": {"HostVPCId": {"type": "string"}},
            },
        )
        assert resolver["/properties/HostVPCId/format"] == "AWS::EC2::VPC.Id"

    def test_nested_attribute_formats_added(self, tmp_path):
        """Read-only attributes inside a definition get a format too."""
        elb = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::ElasticLoadBalancing::LoadBalancer",
                "properties": {"SourceSecurityGroup": {"$ref": "#/definitions/SourceSecurityGroup"}},
                "definitions": {
                    "SourceSecurityGroup": {
                        "type": "object",
                        "properties": {
                            "GroupName": {"type": "string"},
                            "OwnerAlias": {"type": "string"},
                        },
                    }
                },
            },
        )
        group = "/definitions/SourceSecurityGroup/properties"
        assert elb[f"{group}/GroupName/format"] == "AWS::EC2::SecurityGroup.Name"
        assert f"{group}/OwnerAlias/format" not in elb
        portal = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::APIPortal::Portal",
                "properties": {"EndpointConfiguration": {"$ref": "#/definitions/EndpointConfiguration"}},
                "definitions": {
                    "EndpointConfiguration": {
                        "type": "object",
                        "properties": {"PortalDomainHostedZoneId": {"type": "string"}},
                    }
                },
            },
        )
        assert (
            portal["/definitions/EndpointConfiguration/properties/PortalDomainHostedZoneId/format"]
            == "AWS::Route53::AliasTarget.HostedZoneId"
        )

    def test_sns_topic_kms_master_key_id_allows_empty(self, tmp_path):
        """SNS Topic KmsMasterKeyId accepts "" alongside the KMS formats (#102)."""
        from jsonschema import Draft7Validator, FormatChecker

        checker = FormatChecker()
        for name, pattern in {
            "AWS::KMS::Key.Arn": r"^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)/.+$",
            "AWS::KMS::Key.Id": r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            "AWS::KMS::Alias.AliasName": r"^alias/[a-zA-Z0-9:/_-]+$",
        }.items():
            checker.checks(name)(lambda v, p=pattern: not isinstance(v, str) or bool(re.match(p, v)))

        def run(type_name):
            sub = tmp_path / type_name.replace("::", "_")
            sub.mkdir()
            return self._run_one(
                sub,
                {
                    "typeName": type_name,
                    "properties": {"KmsMasterKeyId": {"type": "string"}},
                },
            )

        patches = run("AWS::SNS::Topic")
        validator = Draft7Validator(
            {"type": "string", "anyOf": patches["/properties/KmsMasterKeyId/anyOf"]},
            format_checker=checker,
        )
        assert validator.is_valid("")
        assert validator.is_valid("arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab")
        assert not validator.is_valid("not a key!")
        # other types keep the strict three-format anyOf
        other = run("AWS::SQS::Queue")["/properties/KmsMasterKeyId/anyOf"]
        assert {"enum": [""]} not in other

    def test_lambda_function_kms_key_arn_allows_empty(self, tmp_path):
        """Lambda Function KmsKeyArn accepts "" alongside the key ARN format (#113)."""
        from jsonschema import Draft7Validator, FormatChecker

        checker = FormatChecker()
        checker.checks("AWS::KMS::Key.Arn")(
            lambda v: not isinstance(v, str)
            or bool(re.match(r"^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)/.+$", v))
        )

        def run(type_name):
            sub = tmp_path / type_name.replace("::", "_")
            sub.mkdir()
            return self._run_one(
                sub,
                {
                    "typeName": type_name,
                    "properties": {
                        "KmsKeyArn": {"type": "string"},
                        "DurableConfig": {"$ref": "#/definitions/DurableConfig"},
                    },
                    "definitions": {
                        "DurableConfig": {
                            "type": "object",
                            "properties": {"KMSKeyArn": {"type": "string"}},
                        }
                    },
                },
            )

        patches = run("AWS::Lambda::Function")
        assert "/properties/KmsKeyArn/format" not in patches
        validator = Draft7Validator(
            {"type": "string", "anyOf": patches["/properties/KmsKeyArn/anyOf"]},
            format_checker=checker,
        )
        assert validator.is_valid("")
        assert validator.is_valid("arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab")
        assert not validator.is_valid("not a key!")
        # the type's other key ARN property keeps the plain format
        durable = "/definitions/DurableConfig/properties/KMSKeyArn/format"
        assert patches[durable] == "AWS::KMS::Key.Arn"
        # other types keep the plain format from the generic mapping
        other = run("AWS::Lambda::CapacityProvider")
        assert other["/properties/KmsKeyArn/format"] == "AWS::KMS::Key.Arn"
        assert "/properties/KmsKeyArn/anyOf" not in other

    def test_empty_shared_definition_not_stamped(self, tmp_path):
        """Empty {} shared defs are skipped; non-empty shared defs still stamp (#31)."""
        patches = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::Example::Thing",
                "properties": {},
                "definitions": {
                    "PassThroughProp": {},
                    "SharedRole": {"type": "string"},
                    "A": {
                        "type": "object",
                        "properties": {"FooRoleArn": {"$ref": "#/definitions/PassThroughProp"}},
                    },
                    "B": {
                        "type": "object",
                        "properties": {"BarRoleArn": {"$ref": "#/definitions/SharedRole"}},
                    },
                    "C": {
                        "type": "object",
                        "properties": {"BazRoleArn": {"$ref": "#/definitions/SharedRole"}},
                    },
                },
            },
        )
        assert "/definitions/PassThroughProp/format" not in patches
        assert patches["/definitions/SharedRole/format"] == "AWS::IAM::Role.Arn"

    def test_arn_only_role_properties_get_plain_format(self, tmp_path):
        """*Role properties that accept an ARN only get a plain format."""
        spot = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::EC2::SpotFleet",
                "properties": {},
                "definitions": {
                    "SpotFleetRequestConfigData": {
                        "type": "object",
                        "properties": {"IamFleetRole": {"type": "string"}},
                    }
                },
            },
        )
        assert (
            spot[
                "/definitions/SpotFleetRequestConfigData"
                "/properties/IamFleetRole/format"
            ]
            == "AWS::IAM::Role.Arn"
        )

        bucket = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::S3::Bucket",
                "properties": {},
                "definitions": {
                    "ReplicationConfiguration": {
                        "type": "object",
                        "properties": {"Role": {"type": "string"}},
                    }
                },
            },
        )
        assert (
            bucket["/definitions/ReplicationConfiguration/properties/Role/format"]
            == "AWS::IAM::Role.Arn"
        )

    def test_batch_role_properties_accept_arn_or_name(self, tmp_path):
        """Batch accepts an ARN or a role name, so these get an anyOf."""
        batch = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::Batch::ComputeEnvironment",
                "properties": {"ServiceRole": {"type": "string"}},
                "definitions": {
                    "ComputeResources": {
                        "type": "object",
                        "properties": {"SpotIamFleetRole": {"type": "string"}},
                    }
                },
            },
        )
        expected = [
            {"format": "AWS::IAM::Role.Arn"},
            {"format": "AWS::IAM::Role.Name"},
        ]
        # a MANAGED environment treats "" as unset (#114)
        assert batch["/properties/ServiceRole/anyOf"] == [*expected, {"enum": [""]}]
        assert (
            batch[
                "/definitions/ComputeResources/properties/SpotIamFleetRole/anyOf"
            ]
            == expected
        )
        # an ARN-only format must NOT be assigned alongside the anyOf
        assert "/properties/ServiceRole/format" not in batch
        # the name branch is a named format, never an inline regex
        assert all("pattern" not in branch for branch in expected)

    def test_batch_service_role_allows_empty(self, tmp_path):
        """Batch ServiceRole accepts "" alongside the role formats (#114)."""
        from jsonschema import Draft7Validator, FormatChecker

        checker = FormatChecker()
        for name, pattern in {
            "AWS::IAM::Role.Arn": r"^arn:aws[a-zA-Z-]*:iam::\d{12}:role/.+$",
            "AWS::IAM::Role.Name": r"^(/[!-~]+/)?[a-zA-Z0-9_+=,.@-]{1,64}$",
        }.items():
            checker.checks(name)(lambda v, p=pattern: not isinstance(v, str) or bool(re.match(p, v)))

        batch = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::Batch::ComputeEnvironment",
                "properties": {"ServiceRole": {"type": "string"}},
                "definitions": {
                    "ComputeResources": {
                        "type": "object",
                        "properties": {"SpotIamFleetRole": {"type": "string"}},
                    }
                },
            },
        )

        def validator(path):
            return Draft7Validator({"type": "string", "anyOf": batch[path]}, format_checker=checker)

        service_role = validator("/properties/ServiceRole/anyOf")
        assert service_role.is_valid("")
        assert service_role.is_valid("BatchServiceRole")
        assert service_role.is_valid("arn:aws:iam::123456789012:role/BatchServiceRole")
        assert not service_role.is_valid("not a role!")
        # SpotIamFleetRole keeps the two formats alone
        spot_role = validator("/definitions/ComputeResources/properties/SpotIamFleetRole/anyOf")
        assert not spot_role.is_valid("")

    def test_ecs_task_definition_roles_accept_arn_or_name(self, tmp_path):
        """ECS accepts a role name in TaskRoleArn and ExecutionRoleArn (#101)."""
        ecs = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::ECS::TaskDefinition",
                "properties": {
                    "TaskRoleArn": {"type": "string"},
                    "ExecutionRoleArn": {"type": "string"},
                },
            },
        )
        expected = [
            {"format": "AWS::IAM::Role.Arn"},
            {"format": "AWS::IAM::Role.Name"},
        ]
        for prop in ("TaskRoleArn", "ExecutionRoleArn"):
            assert ecs[f"/properties/{prop}/anyOf"] == expected
            # the *RoleArn suffix match must not add an ARN-only format
            assert f"/properties/{prop}/format" not in ecs

    def test_cloudtrail_trail_cloudwatch_logs_role_arn_allows_empty(self, tmp_path):
        """CloudTrail Trail CloudWatchLogsRoleArn accepts the documented "" (#178)."""
        from jsonschema import Draft7Validator, FormatChecker

        checker = FormatChecker()
        checker.checks("AWS::IAM::Role.Arn")(
            lambda v: not isinstance(v, str)
            or bool(re.match(r"^arn:aws[a-zA-Z-]*:iam::\d{12}:role/.+$", v))
        )

        def run(type_name):
            sub = tmp_path / type_name.replace("::", "_")
            sub.mkdir()
            return self._run_one(
                sub,
                {
                    "typeName": type_name,
                    "properties": {"CloudWatchLogsRoleArn": {"type": "string"}},
                },
            )

        patches = run("AWS::CloudTrail::Trail")
        # the *RoleArn suffix match must not add an ARN-only format
        assert "/properties/CloudWatchLogsRoleArn/format" not in patches
        validator = Draft7Validator(
            {"type": "string", "anyOf": patches["/properties/CloudWatchLogsRoleArn/anyOf"]},
            format_checker=checker,
        )
        assert validator.is_valid("")
        assert validator.is_valid("arn:aws:iam::123456789012:role/TrailLogRole")
        assert not validator.is_valid("TrailLogRole")
        # other types keep the plain format from the suffix match
        other = run("AWS::CloudTrail::EventDataStore")
        assert other["/properties/CloudWatchLogsRoleArn/format"] == "AWS::IAM::Role.Arn"

    def test_vpc_peering_connection_peer_role_arn_has_no_format(self, tmp_path):
        """A same-account peering deploys with any PeerRoleArn, "" included (#179)."""

        def run(type_name, prop):
            sub = tmp_path / type_name.replace("::", "_")
            sub.mkdir()
            return self._run_one(
                sub,
                {"typeName": type_name, "properties": {prop: {"type": "string"}}},
            )

        peering = run("AWS::EC2::VPCPeeringConnection", "PeerRoleArn")
        assert not any("PeerRoleArn" in path for path in peering)
        # the same property name on any other type keeps the suffix-match format
        other = run("AWS::EC2::TransitGatewayPeeringAttachment", "PeerRoleArn")
        assert other["/properties/PeerRoleArn/format"] == "AWS::IAM::Role.Arn"

    def test_iam_role_name_has_name_format(self, tmp_path):
        """Ref to an AWS::IAM::Role returns RoleName, so it carries Role.Name (#101)."""
        role = self._run_one(
            tmp_path,
            {
                "typeName": "AWS::IAM::Role",
                "properties": {
                    "Arn": {"type": "string"},
                    "RoleName": {"type": "string"},
                },
            },
        )
        assert role["/properties/RoleName/format"] == "AWS::IAM::Role.Name"
        assert role["/properties/Arn/format"] == "AWS::IAM::Role.Arn"


_PARTITION_ARNS = [
    f"arn:{partition}:iam::123456789012:role/config"
    for partition in (
        "aws", "aws-cn", "aws-us-gov", "aws-iso", "aws-iso-b", "aws-iso-e",
        "aws-iso-f", "aws-eusc",
    )
]


class TestWidenPartitionPatterns:
    @pytest.mark.parametrize(
        "pattern",
        [
            "arn:(aws|aws-cn|aws-us-gov):iam::[0-9]*:(role)\\/.*",
            "^arn:aws:iam::\\d{12}:role/.+$",
            "arn:aws(|-cn|-us-gov):iam::[0-9]*:role/.*",
            "arn:((aws)|(aws-cn)|(aws-us-gov)):iam::\\d{12}:role/.*",
            "^arn:(aws|aws-us-gov|aws-cn|aws-iso|aws-iso-b):iam::\\d{12}:role/.*$",
            "^arn:aws-cn:iam::\\d{12}:role/.+$",
            "^arn:aws-us-gov:iam::\\d{12}:role/.+$",
            "^arn:aws-iso:iam::\\d{12}:role/.+$",
            "^arn:(aws-cn|aws-us-gov):iam::\\d{12}:role/.+$",
            "^arn:aws-(?:cn|us-gov):iam::\\d{12}:role/.+$",
        ],
    )
    def test_arn_accepts_every_partition(self, pattern):
        widened = re.compile(widen_pattern(pattern))
        for arn in _PARTITION_ARNS:
            assert widened.search(arn), (pattern, arn)
        assert not widened.search("arn:azure:iam::123456789012:role/config")

    def test_keeps_the_original_alternatives(self):
        assert (
            widen_pattern("arn:(aws|aws-cn|aws-us-gov):iam::")
            == "arn:(aws|aws-cn|aws-us-gov|aws[a-z\\-]*):iam::"
        )
        assert widen_pattern("arn:aws(-cn)?:iam::") == "arn:(?:aws(-cn)?|aws[a-z\\-]*):iam::"
        assert widen_pattern("^arn:aws") == "^arn:aws[a-z\\-]*"

    def test_character_classes_do_not_end_the_partition(self):
        assert (
            widen_pattern("arn:(aws|aws[)(]cn):iam::")
            == "arn:(aws|aws[)(]cn|aws[a-z\\-]*):iam::"
        )
        assert widen_pattern("arn:aws[:]?:iam::") == "arn:(?:aws[:]?|aws[a-z\\-]*):iam::"

    @pytest.mark.parametrize(
        "pattern",
        [
            # already accepts every partition
            "arn:aws[a-z\\-]*:iam::",
            "arn:aws(-[a-z]+)*:iam::",
            "arn:(aws|aws-us-gov|aws-cn|aws-iso|aws-iso-b)(-[a-z]+)?:airflow:",
            "arn:aws.*",
            "arn:.+:iam::",
            "arn:azure:iam::",
            r"^[arn:aws\-cn:]$",
            "^[arn:aws:]$",
            r"^\arn:aws-cn:iam::.*$",
            # contains a lookaround, a backreference, or a partition crossing | $ or )
            "^(?!arn:aws:).+$",
            "^(?<!x)arn:aws:iam::",
            "^arn:aws|foo:bar$",
            "^arn:aws$",
            "^(\\d)\\1:arn:aws:",
        ],
    )
    def test_leaves_alone(self, pattern):
        assert widen_pattern(pattern) == pattern

    def test_safe_partition_in_an_alternative_is_widened(self):
        pattern = re.compile(widen_pattern("^(?:arn:aws|arn:aws-cn:s3):x$"))
        # The first arm crosses an alternation and must retain its original match.
        assert pattern.fullmatch("arn:aws:x")
        for arn in _PARTITION_ARNS:
            partition = arn.split(":")[1]
            assert pattern.fullmatch(f"arn:{partition}:s3:x")
        assert not pattern.fullmatch("arn:azure:s3:x")

    @pytest.mark.parametrize(
        "pattern, suffix",
        [
            ("^arn:aws:s3:::bucket/arn:$", "s3:::bucket/arn:"),
            ("^arn:aws:iam::[arn:]+$", "iam::arn:"),
        ],
    )
    def test_literal_arn_in_resource_does_not_block_widening(self, pattern, suffix):
        widened = re.compile(widen_pattern(pattern))
        for arn in _PARTITION_ARNS:
            partition = arn.split(":")[1]
            assert widened.fullmatch(f"arn:{partition}:{suffix}")
        assert not widened.fullmatch(f"arn:azure:{suffix}")

    @pytest.mark.parametrize(
        "pattern",
        [
            "arn:(aws|aws-cn):iam::\\d{12}:role/x|arn:aws:s3:::b",
            "^arn:(aws|arn:aws:x):s3$",
            "^arn:aws-cn:iam::\\d{12}:role/.+$",
            "^arn:(aws-cn|aws-us-gov):iam::\\d{12}:role/.+$",
        ],
    )
    def test_idempotent(self, pattern):
        once = widen_pattern(pattern)
        assert widen_pattern(once) == once

    def test_nested_arn_widens_the_outer_segment(self):
        assert (
            widen_pattern("^arn:(aws|arn:aws:x):s3$")
            == "^arn:(aws|arn:aws:x|aws[a-z\\-]*):s3$"
        )

    def test_applied_to_nested_patterns_only(self):
        schema = {
            "properties": {
                "RoleArn": {"type": "string", "pattern": "^arn:aws:iam::"},
                "pattern": {"type": "string", "description": "arn:aws:"},
            },
            "definitions": {"X": {"items": [{"pattern": "arn:aws:s3:::"}]}},
        }
        widen_partition_patterns(schema)
        assert schema["properties"]["RoleArn"]["pattern"] == "^arn:aws[a-z\\-]*:iam::"
        assert schema["properties"]["pattern"]["description"] == "arn:aws:"
        assert schema["definitions"]["X"]["items"][0]["pattern"] == "arn:aws[a-z\\-]*:s3:::"

    def test_registry_schemas_are_widened_when_parsed(self, tmp_path):
        """The schemas generator widens each downloaded schema; the raw copy is kept as is."""
        import io
        import zipfile

        from cfn_schemas.generators.schemas import SchemasGenerator

        schema = {
            "typeName": "AWS::Config::ConfigurationRecorder",
            "properties": {"RoleARN": {"type": "string", "pattern": "arn:aws:iam::"}},
        }
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as zf:
            zf.writestr("aws-config-configurationrecorder.json", json.dumps(schema))
        gen = SchemasGenerator(schemas_dir=tmp_path / "schemas")
        raw, patched = gen._parse_schema_zip(data.getvalue())
        rt = "AWS::Config::ConfigurationRecorder"
        assert raw[rt]["properties"]["RoleARN"]["pattern"] == "arn:aws:iam::"
        assert patched[rt]["properties"]["RoleARN"]["pattern"] == "arn:aws[a-z\\-]*:iam::"

    def test_smithy_patterns_are_widened(self, tmp_path):
        """The smithy generator widens each pattern it emits."""
        from cfn_schemas.generators.smithy import Patch, SmithyGenerator

        schema_dir = tmp_path / "registry"
        schema_dir.mkdir()
        (schema_dir / "aws-config-configurationrecorder.json").write_text(json.dumps({
            "typeName": "AWS::Config::ConfigurationRecorder",
            "properties": {"RoleARN": {"type": "string"}},
        }))
        model = tmp_path / "models" / "config" / "service" / "2014-11-12"
        model.mkdir(parents=True)
        (model / "config-2014-11-12.json").write_text(json.dumps({
            "shapes": {"com.amazonaws.config#String": {
                "type": "string",
                "traits": {"smithy.api#pattern": "^arn:aws:iam::\\d{12}:role/.+$"},
            }},
        }))
        gen = SmithyGenerator(schemas_dir=tmp_path / "schemas")
        patches = {"AWS::Config::ConfigurationRecorder": {
            "/properties/RoleARN": Patch(["config", "2014-11-12"], "com.amazonaws.config#String"),
        }}
        gen._write_all_patches(patches, tmp_path / "models", schema_dir)
        out = json.loads(
            (gen.patches_dir / "aws_config_configurationrecorder" / "smithy.json").read_text()
        )
        assert out == [{
            "op": "add",
            "path": "/properties/RoleARN/pattern",
            "value": "^arn:aws[a-z\\-]*:iam::\\d{12}:role/.+$",
        }]


class TestManualGenerator:
    def test_validates_good_patches(self, tmp_path):
        _make_generator(tmp_path)
        patches_dir = tmp_path / "schemas" / "patches" / "extensions" / "aws_s3_bucket"
        patches_dir.mkdir(parents=True)
        (patches_dir / "manual.json").write_text(
            json.dumps([{"op": "add", "path": "/properties/X/enum", "value": ["a"]}])
        )
        from cfn_schemas.generators.manual import ManualPatchesGenerator
        m = ManualPatchesGenerator(schemas_dir=tmp_path / "schemas")
        m.run()  # should not raise

    def test_rejects_bad_op(self, tmp_path):
        patches_dir = tmp_path / "schemas" / "patches" / "extensions" / "aws_s3_bucket"
        patches_dir.mkdir(parents=True)
        (patches_dir / "manual.json").write_text(
            json.dumps([{"op": "invalid", "path": "/x"}])
        )
        from cfn_schemas.generators.manual import ManualPatchesGenerator
        m = ManualPatchesGenerator(schemas_dir=tmp_path / "schemas")
        with pytest.raises(ValueError):
            m.run()


class TestSamOverrides:
    def test_endpoint_configuration_string_branch_added(self, tmp_path):
        from cfn_schemas.generators.sam import SamGenerator

        gen = SamGenerator(schemas_dir=tmp_path / "schemas")
        schema = {
            "typeName": "AWS::Serverless::Api",
            "properties": {
                "EndpointConfiguration": {
                    "anyOf": [
                        {"type": "object"},
                        {"$ref": "#/definitions/EndpointConfiguration"},
                    ]
                }
            },
        }
        gen._apply_overrides(schema, "AWS::Serverless::Api")
        branches = schema["properties"]["EndpointConfiguration"]["anyOf"]
        # String shorthand (cfn-lint#4736) added; existing forms untouched.
        assert {"type": "string", "enum": ["EDGE", "REGIONAL", "PRIVATE"]} in branches
        assert {"type": "object"} in branches
        assert {"$ref": "#/definitions/EndpointConfiguration"} in branches

    def test_apply_overrides_is_idempotent(self, tmp_path):
        from cfn_schemas.generators.sam import SamGenerator

        gen = SamGenerator(schemas_dir=tmp_path / "schemas")
        schema = {"properties": {"EndpointConfiguration": {"anyOf": [{"type": "object"}]}}}
        gen._apply_overrides(schema, "AWS::Serverless::Api")
        gen._apply_overrides(schema, "AWS::Serverless::Api")
        branches = schema["properties"]["EndpointConfiguration"]["anyOf"]
        assert branches.count(
            {"type": "string", "enum": ["EDGE", "REGIONAL", "PRIVATE"]}
        ) == 1

    def test_no_override_for_unlisted_type(self, tmp_path):
        from cfn_schemas.generators.sam import SamGenerator

        gen = SamGenerator(schemas_dir=tmp_path / "schemas")
        schema = {"properties": {"EndpointConfiguration": {"anyOf": [{"type": "object"}]}}}
        gen._apply_overrides(schema, "AWS::Serverless::Function")
        assert schema["properties"]["EndpointConfiguration"]["anyOf"] == [{"type": "object"}]


class TestSmithyGenerator:
    SERVICE = "transfer"
    VERSION = "2018-11-05"
    RESOURCE_TYPE = "AWS::Transfer::Profile"

    def _run(self, tmp_path, tag_length, other_length):
        from cfn_schemas.generators.smithy import Patch, SmithyGenerator

        model_dir = tmp_path / "models" / self.SERVICE / "service" / self.VERSION
        model_dir.mkdir(parents=True)
        (model_dir / f"{self.SERVICE}-{self.VERSION}.json").write_text(
            json.dumps(
                {
                    "shapes": {
                        "smithy#Tags": {
                            "type": "list",
                            "traits": {"smithy.api#length": tag_length},
                        },
                        "smithy#CertificateIds": {
                            "type": "list",
                            "traits": {"smithy.api#length": other_length},
                        },
                    }
                }
            )
        )

        schema_dir = tmp_path / "registry"
        schema_dir.mkdir()
        (schema_dir / "aws-transfer-profile.json").write_text(
            json.dumps(
                {
                    "typeName": self.RESOURCE_TYPE,
                    "properties": {
                        "Tags": {"type": "array"},
                        "CertificateIds": {"type": "array"},
                    },
                }
            )
        )

        source = [self.SERVICE, self.VERSION]
        all_patches = {
            self.RESOURCE_TYPE: {
                "/properties/Tags": Patch(source=source, shape="smithy#Tags"),
                "/properties/CertificateIds": Patch(
                    source=source, shape="smithy#CertificateIds"
                ),
            }
        }

        SmithyGenerator(schemas_dir=tmp_path)._write_all_patches(
            all_patches, tmp_path / "models", schema_dir
        )

        out = tmp_path / "patches" / "extensions" / "aws_transfer_profile" / "smithy.json"
        return {p["path"]: p.get("value") for p in json.loads(out.read_text())}

    def test_elasticsearch_instance_type_enums_are_skipped(self):
        """The model's 58 instance types miss t3 and Graviton, which deploy (#164)."""
        from cfn_schemas.generators.smithy import _SKIP_RESOURCE_PATHS

        skipped = _SKIP_RESOURCE_PATHS["AWS::Elasticsearch::Domain"]
        for prop in ("InstanceType", "DedicatedMasterType"):
            assert f"/definitions/ElasticsearchClusterConfig/properties/{prop}" in skipped

    def test_tags_minimum_is_not_emitted(self, tmp_path):
        """A model minimum on the resource-tag list is dropped, the maximum kept (#86)."""
        patches = self._run(
            tmp_path, tag_length={"min": 1, "max": 50}, other_length={"min": 1, "max": 10}
        )

        assert "/properties/Tags/minItems" not in patches
        assert patches["/properties/Tags/maxItems"] == 50

    def test_other_list_minimums_are_untouched(self, tmp_path):
        """Only Tags is exempt; every other list keeps its model minimum (#86)."""
        patches = self._run(
            tmp_path, tag_length={"min": 1, "max": 50}, other_length={"min": 1, "max": 10}
        )

        assert patches["/properties/CertificateIds/minItems"] == 1
        assert patches["/properties/CertificateIds/maxItems"] == 10

    def test_tags_maximum_alone_still_emitted(self, tmp_path):
        patches = self._run(
            tmp_path, tag_length={"max": 200}, other_length={"min": 2, "max": 10}
        )

        assert "/properties/Tags/minItems" not in patches
        assert patches["/properties/Tags/maxItems"] == 200


def _make_generator(tmp_path: Path) -> BaseGenerator:
    """Create a concrete generator for testing base class methods."""
    schemas_dir = tmp_path / "schemas"
    schemas_dir.mkdir(exist_ok=True)

    class _TestGen(BaseGenerator):
        def run(self):
            pass

    return _TestGen(schemas_dir=schemas_dir)


class TestRegistryGapTypes:
    def _gen(self, tmp_path):
        from cfn_schemas.generators.schemas import SchemasGenerator

        return SchemasGenerator(schemas_dir=tmp_path / "schemas")

    def test_types_are_added_to_listed_regions_from_us_east_1(self, tmp_path):
        from cfn_schemas.generators.schemas import _REGISTRY_GAP_TYPES

        mappings = {
            "us-east-1": {t: f"h-{t}" for t in _REGISTRY_GAP_TYPES},
            "ca-west-1": {},
            "us-west-2": {},
        }
        self._gen(tmp_path)._include_registry_gap_types(mappings)
        assert mappings["ca-west-1"]["AWS::DMS::Certificate"] == "h-AWS::DMS::Certificate"
        assert "AWS::MediaLive::Input" not in mappings["ca-west-1"]
        assert mappings["us-west-2"] == {}

    def test_region_zip_entry_is_not_overridden(self, tmp_path):
        mappings = {
            "us-east-1": {"AWS::MediaLive::Input": "us"},
            "us-east-2": {"AWS::MediaLive::Input": "own"},
            "eu-west-2": {},
        }
        self._gen(tmp_path)._include_registry_gap_types(mappings)
        assert mappings["us-east-2"]["AWS::MediaLive::Input"] == "own"
        assert mappings["eu-west-2"]["AWS::MediaLive::Input"] == "us"

    def test_uses_existing_us_east_1_file_when_not_downloaded(self, tmp_path):
        gen = self._gen(tmp_path)
        gen.providers_dir.mkdir(parents=True)
        (gen.providers_dir / "us-east-1.json").write_text(
            json.dumps({"AWS::MediaLive::Input": "us"})
        )
        mappings = {"eu-west-2": {}}
        gen._include_registry_gap_types(mappings)
        assert mappings["eu-west-2"] == {"AWS::MediaLive::Input": "us"}

    def test_listed_regions_are_known_regions(self):
        from cfn_schemas.generators.schemas import _REGISTRY_GAP_TYPES, _SKIP_REGIONS, REGIONS

        listed = {r for regions in _REGISTRY_GAP_TYPES.values() for r in regions}
        assert listed <= set(REGIONS) - _SKIP_REGIONS - {"us-east-1"}


class TestAuditPatches:
    def _populate_schemas(self, tmp_path, raw_schema: dict, provider_patches: list[dict] | None = None):
        import io
        import zipfile

        from cfn_schemas.generators.schemas import SchemasGenerator

        schemas_dir = tmp_path / "schemas"
        rt = raw_schema["typeName"]
        if provider_patches is not None:
            patch_dir = schemas_dir / "patches" / "providers" / rt.replace("::", "_").lower()
            patch_dir.mkdir(parents=True, exist_ok=True)
            (patch_dir / "fix.json").write_text(json.dumps(provider_patches))

        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as zf:
            zf.writestr("schema.json", json.dumps(raw_schema))

        gen = SchemasGenerator(schemas_dir=schemas_dir)
        gen.resources_dir.mkdir(parents=True, exist_ok=True)
        gen.providers_dir.mkdir(parents=True, exist_ok=True)
        raw_dir = schemas_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)

        raw, patched = gen._parse_schema_zip(data.getvalue())
        _, region_mappings = gen._build_content_store({"us-east-1": patched})
        gen._build_raw_store({"us-east-1": raw}, raw_dir)
        gen._write_region_mappings(region_mappings)
        return schemas_dir

    def test_audits_provider_patches_against_raw_schemas(self, tmp_path):
        """Provider patches are audited against raw (pre-patch) hashes, not post-patch provider hashes."""
        from cfn_schemas.audit import audit_patches

        raw_schema = {
            "typeName": "AWS::Example::Widget",
            "properties": {
                "RoleArn": {"type": "string", "pattern": "^arn:aws:iam::"},
                "Mode": {"type": "string"},
            },
        }
        provider_patches = [
            {"op": "add", "path": "/properties/Extra", "value": {"type": "string"}},
            {"op": "remove", "path": "/properties/DoesNotExist"},
        ]
        schemas_dir = self._populate_schemas(tmp_path, raw_schema, provider_patches)

        result = audit_patches(schemas_dir)
        assert result.total_files == 1
        assert result.total_patches == 2
        assert len(result.broken) == 1
        assert result.broken[0].resource_type == "AWS::Example::Widget"
        assert result.broken[0].path == "/properties/DoesNotExist"

    def test_audits_provider_and_extension_patches_against_respective_stores(self, tmp_path):
        """Provider patches check raw schemas while extension patches check post-patch resources."""
        from cfn_schemas.audit import audit_patches

        raw_schema = {
            "typeName": "AWS::Example::Widget",
            "properties": {
                "Mode": {"type": "string", "enum": ["A", "B"]},
            },
        }
        provider_patches = [
            {"op": "add", "path": "/properties/AddedProp", "value": {"type": "string"}},
            {"op": "add", "path": "/properties/Mode/enum", "value": ["A", "B"]},
        ]
        schemas_dir = self._populate_schemas(tmp_path, raw_schema, provider_patches)

        ext_dir = schemas_dir / "patches" / "extensions" / "aws_example_widget"
        ext_dir.mkdir(parents=True, exist_ok=True)
        (ext_dir / "manual.json").write_text(
            json.dumps([
                {"op": "add", "path": "/properties/AddedProp/minLength", "value": 1},
            ])
        )

        result = audit_patches(schemas_dir)
        assert result.total_files == 2
        assert result.total_patches == 3
        assert result.broken == []
        assert len(result.redundant) == 1
        assert result.redundant[0].path == "/properties/Mode/enum"

    def test_empty_raw_dir_does_not_flag_provider_patches_as_unknown(self, tmp_path):
        """An empty schemas/raw directory skips provider patch auditing without false BROKEN errors."""
        from cfn_schemas.audit import audit_patches

        schemas_dir = tmp_path / "schemas"
        (schemas_dir / "providers").mkdir(parents=True)
        (schemas_dir / "resources").mkdir(parents=True)
        (schemas_dir / "raw").mkdir(parents=True)
        patch_dir = schemas_dir / "patches" / "providers" / "aws_example_widget"
        patch_dir.mkdir(parents=True)
        (patch_dir / "fix.json").write_text(
            json.dumps([{"op": "remove", "path": "/properties/Foo"}])
        )

        result = audit_patches(schemas_dir)
        assert result.total_files == 0
        assert result.issues == []
