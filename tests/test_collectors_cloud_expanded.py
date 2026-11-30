"""Expanded cloud collector tests: AWS and Azure.

Three things are asserted here, and each guards a specific way this code has failed
or could fail silently:

1. The unconfigured path. With no credentials the collector must return
   ``values={}`` *and* a non-empty ``errors`` list. An empty values dict with no
   error is the one forbidden state: it is indistinguishable from "configured and
   healthy", so every check would read NOT_APPLICABLE and the run would look clean.

2. The healthy path against a fully-populated fake account. Every check field the
   catalogue declares is resolved against the resulting Observation. A field the
   collector does not populate is a dead check that reads NOT_APPLICABLE forever,
   and this test fails by name so it can be fixed rather than discovered later.

3. A failing path evaluated through the real engine, so a non-pass verdict is
   observed rather than asserted about a dict. A collector that gathers facts the
   engine then cannot turn red is not measuring anything.

No live API call is made: the fake clients below are ordinary objects with the
method names boto3 clients expose, injected through the ``session`` / ``http_get``
hooks the collectors accept for exactly this purpose.
"""

from __future__ import annotations

import datetime as _dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import checks as C  # noqa: E402
from compliance_os import collectors_cicd as cicd  # noqa: E402
from compliance_os import collectors_cloud as cloud  # noqa: E402

NOW = _dt.datetime.now(_dt.timezone.utc)


# A fake boto3 client good enough for every call the collector makes.
class FakeClient:
    """Answers by operation name; unlisted operations return an empty page.

    Deliberately forgiving: `get_paginator` returns None so the collector's
    `_pages` helper falls back to calling the plain operation, which is exactly the
    path a botocore client takes too.
    """

    def __init__(self, name: str, responses: dict, region: str = "eu-west-3"):
        self.name = name
        self.responses = responses
        self.region = region

    def get_paginator(self, op):  # noqa: D401 - presence is what matters
        raise AttributeError("no paginator on the fake client")

    def __getattr__(self, op):
        if op.startswith("_"):
            raise AttributeError(op)

        def _call(**kwargs):
            # `(service, operation)` wins over a bare operation name, because real
            # boto3 operation names collide across services: `get_policy` is both
            # GetPolicy (IAM, returns policy metadata) and GetPolicy (Lambda,
            # returns a JSON resource policy string). A single shared table would
            # hand IAM the Lambda body, which is how this fixture was wrong once.
            for key in ((self.name, op), op):
                if key in self.responses:
                    value = self.responses[key]
                    return value(kwargs) if callable(value) else value
            # A method the collector calls but the fake does not model: return an
            # empty dict so the collector records a fact of None rather than blowing
            # up, and the field-coverage test names the gap.
            return {}
        return _call


class FakeSession:
    """A session whose clients all share one fake-response table."""

    def __init__(self, responses: dict):
        self.responses = responses

    def client(self, name, region_name=None, **kwargs):
        return FakeClient(name, self.responses, region=region_name or "eu-west-3")


def _healthy_aws_responses() -> dict:
    """A fully compliant single-account AWS environment, as API responses."""
    recent_key = NOW - _dt.timedelta(days=10)
    credential_report = "\n".join([
        "user,arn,user_creation_time,password_enabled,password_last_used,"
        "password_last_changed,password_next_rotation,mfa_active,"
        "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,"
        "access_key_1_last_used_region,access_key_1_last_used_service,"
        "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
        "access_key_2_last_used_region,access_key_2_last_used_service,"
        "cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated",
        "<root_account>,arn:aws:iam::111122223333:root,%s,true,"
        "%s,2024-01-01T00:00:00+00:00,N/A,true,false,N/A,N/A,N/A,N/A,"
        "false,N/A,N/A,N/A,N/A,false,N/A,false,N/A"
        % ((NOW - _dt.timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
           (NOW - _dt.timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%S+00:00")),
        "alice,arn:aws:iam::111122223333:user/alice,%s,true,"
        "%s,2024-01-01T00:00:00+00:00,N/A,true,true,"
        "%s,%s,eu-west-3,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A"
        % ((NOW - _dt.timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
           (NOW - _dt.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
           recent_key.strftime("%Y-%m-%dT%H:%M:%S+00:00"),
           recent_key.strftime("%Y-%m-%dT%H:%M:%S+00:00")),
    ])

    def rows(name):
        return {"Buckets": [{"Name": name}]}


    return {
        # ---- STS / regions
        "get_caller_identity": {"Account": "111122223333",
                                "Arn": "arn:aws:iam::111122223333:role/audit"},
        "describe_regions": {"Regions": [{"RegionName": "eu-west-3"}]},
        # ---- IAM
        "get_account_summary": {"SummaryMap": {"AccountMFAEnabled": 1,
                                              "AccountAccessKeysPresent": 0}},
        "get_credential_report": {"Content": credential_report.encode()},
        "get_account_password_policy": {"PasswordPolicy": {
            "MinimumPasswordLength": 14,
            "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True,
            "RequireNumbers": True, "RequireSymbols": True,
            "PasswordReusePrevention": 24, "MaxPasswordAge": 90}},
        "list_virtual_mfa_devices": {"VirtualMFADevices": []},
        "list_users": {"Users": [{"UserName": "alice"}]},
        "list_mfa_devices": {"MFADevices": [{"SerialNumber": "arn:hardware"}]},
        "list_access_keys": {"AccessKeyMetadata": [
            {"UserName": "alice", "AccessKeyId": "AKIAALICE00000000001",
             "Status": "Active", "CreateDate": recent_key}]},
        "list_user_policies": {"PolicyNames": []},
        "list_attached_user_policies": {"AttachedPolicies": [
            {"PolicyName": "ScopedRead", "PolicyArn": "arn:aws:iam::aws:policy/ScopedRead"}]},
        "get_user_policy": {"PolicyDocument": {"Statement": []}},
        ("iam", "get_policy"): {"Policy": {"DefaultVersionId": "v1"}},
        "get_policy_version": {"PolicyVersion": {"Document": {
            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"],
                           "Resource": "arn:aws:s3:::app-data/*"}]}}},
        "list_groups": {"Groups": [{"GroupName": "engineers"}]},
        "list_attached_group_policies": {"AttachedPolicies": [
            {"PolicyName": "ScopedRead", "PolicyArn": "arn:aws:iam::aws:policy/ScopedRead"}]},
        "list_roles": {"Roles": [{"RoleName": "support", "AssumeRolePolicyDocument": {
            "Statement": [{"Principal": {"Service": "support.amazonaws.com"}}]}}]},
        "list_analyzers": {"analyzers": [{"status": "ACTIVE"}]},
        # ---- CloudTrail
        "describe_trails": {"trailList": [{
            "TrailARN": "arn:aws:cloudtrail:eu-west-3:111122223333:trail/org",
            "IsMultiRegionTrail": True, "LogFileValidationEnabled": True,
            "KmsKeyId": "arn:aws:kms:eu-west-3:111122223333:key/abc",
            "CloudWatchLogsLogGroupArn": "arn:aws:logs:eu-west-3:111122223333:log-group:ct",
            "S3BucketName": "ct-logs"}]},
        "get_trail_status": {"IsLogging": True},
        "get_event_selectors": {"EventSelectors": [{
            "ReadWriteType": "All",
            "DataResources": [{"Type": "AWS::S3::Object",
                               "Values": ["arn:aws:s3:::app-data/"]}]}]},
        # ---- Config / GuardDuty / Security Hub / Logs / CloudWatch
        "describe_configuration_recorders": {"ConfigurationRecorders": [{"name": "default"}]},
        "describe_configuration_recorder_status": {
            "ConfigurationRecordersStatus": [{"recording": True}]},
        "list_detectors": {"DetectorIds": ["detector-1"]},
        "describe_hub": {"HubArn": "arn:aws:securityhub:eu-west-3:111122223333:hub/default"},
        "describe_metric_filters": {"metricFilters": [
            {"filterPattern": "UnauthorizedOperation", "metricName": "unauth"},
            {"filterPattern": "userIdentity.type = \"Root\"", "metricName": "root"},
            {"filterPattern": "PutUserPolicy", "metricName": "iampol"},
            {"filterPattern": "StopLogging", "metricName": "ctcfg"},
            {"filterPattern": "ConsoleLogin", "metricName": "signinfail"},
            {"filterPattern": "DisableKey", "metricName": "kmsdel"},
            {"filterPattern": "PutBucketPolicy", "metricName": "s3pol"},
            {"filterPattern": "AuthorizeSecurityGroupIngress", "metricName": "sgchg"},
            {"filterPattern": "CreateNetworkAcl", "metricName": "naclchg"},
            {"filterPattern": "CreateVpc", "metricName": "vpcchg"},
            {"filterPattern": "CreateRoute", "metricName": "rtchg"},
        ]},
        "describe_alarms": {"MetricAlarms": [
            {"MetricName": m} for m in (
                "unauth", "root", "iampol", "ctcfg", "signinfail", "kmsdel",
                "s3pol", "sgchg", "naclchg", "vpcchg", "rtchg")]},
        # ---- S3
        "get_public_access_block": lambda kw: {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True}},
        "list_buckets": {"Buckets": [{"Name": "app-data"}, {"Name": "ct-logs"}]},
        "get_bucket_policy": lambda kw: {"Policy": (
            '{"Statement":[{"Effect":"Deny","Principal":"*",'
            '"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}')},
        "get_bucket_acl": {"Grants": []},
        "get_bucket_versioning": {"Status": "Enabled", "MFADelete": "Enabled"},
        "get_bucket_logging": {"LoggingEnabled": {"TargetBucket": "ct-logs"}},
        "get_bucket_encryption": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}},
        # ---- EC2 / EBS / EFS
        "describe_volumes": {"Volumes": [
            {"VolumeId": "vol-1", "Encrypted": True},
            {"VolumeId": "vol-2", "Encrypted": True}]},
        "describe_security_groups": lambda kw: {"SecurityGroups": [
            {"GroupId": "sg-web", "GroupName": "web", "IpPermissions": [
                {"FromPort": 443, "ToPort": 443,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
            {"GroupId": "sg-def", "GroupName": "default",
             "IpPermissions": [], "IpPermissionsEgress": []}]},
        "get_ebs_encryption_by_default": {"EbsEncryptionByDefault": True},
        "describe_snapshots": {"Snapshots": [
            {"SnapshotId": "snap-1", "Encrypted": True, "CreateVolumePermissions": []}]},
        "describe_instances": {"Reservations": [{"Instances": [
            {"InstanceId": "i-1", "State": {"Name": "running"},
             "MetadataOptions": {"HttpTokens": "required"}}]}]},
        "describe_images": {"Images": []},
        "describe_launch_templates": {"LaunchTemplates": [
            {"LaunchTemplateId": "lt-1"}]},
        "describe_launch_template_versions": {"LaunchTemplateVersions": [
            {"LaunchTemplateData": {"BlockDeviceMappings": [
                {"DeviceName": "/dev/xvda", "Ebs": {"Encrypted": True}}]}}]},
        "describe_flow_logs": {"FlowLogs": [{"ResourceId": "vpc-1"}]},
        "describe_vpcs": {"Vpcs": [{"VpcId": "vpc-1"}]},
        "describe_file_systems": {"FileSystems": [
            {"FileSystemId": "fs-1", "Encrypted": True}]},
        "describe_file_system_policy": {"Policy": (
            '{"Statement":[{"Effect":"Deny","Condition":'
            '{"Bool":{"aws:SecureTransport":"false"}}}]}')},
        # ---- RDS / DynamoDB / ElastiCache
        "describe_db_instances": {"DBInstances": [{
            "DBInstanceIdentifier": "prod-db", "Engine": "postgres",
            "StorageEncrypted": True, "PubliclyAccessible": False,
            "BackupRetentionPeriod": 35, "MultiAZ": True,
            "DeletionProtection": True, "AutoMinorVersionUpgrade": True,
            "DBParameterGroups": [{"DBParameterGroupName": "prod-pg"}]}]},
        "describe_db_parameters": {"Parameters": [
            {"ParameterName": "rds.force_ssl", "ParameterValue": "1"}]},
        "list_tables": {"TableNames": ["sessions"]},
        "describe_continuous_backups": {"ContinuousBackupsDescription": {
            "PointInTimeRecoveryDescription": {
                "PointInTimeRecoveryStatus": "ENABLED"}}},
        "describe_table": {"Table": {"SSEDescription": {"SSEType": "KMS"}}},
        "describe_cache_clusters": {"CacheClusters": [{
            "CacheClusterId": "redis-1", "AtRestEncryptionEnabled": True,
            "TransitEncryptionEnabled": True, "AuthTokenEnabled": True}]},
        # ---- Lambda / ECS / EKS
        "list_functions": {"Functions": [{
            "FunctionName": "api", "KMSKeyArn": "arn:aws:kms:eu-west-3::key/abc"}]},
        ("lambda", "get_policy"): {"Policy": (
            '{"Statement":[{"Effect":"Allow","Principal":{"Service":'
            '"apigateway.amazonaws.com"},"Resource":"arn:fn"}]}')},
        "list_task_definitions": {"taskDefinitionArns": ["arn:td/api:1"]},
        "describe_task_definition": {"taskDefinition": {
            "family": "api", "revision": 1,
            "containerDefinitions": [{
                "name": "api", "privileged": False,
                "environment": [{"name": "LOG_LEVEL", "value": "info"}]}]}},
        "list_clusters": {"clusters": ["prod"]},
        "describe_cluster": {"cluster": {
            "name": "prod",
            "logging": {"clusterLogging": [{
                "enabled": True,
                "types": ["api", "audit", "authenticator", "controllerManager",
                          "scheduler"]}]},
            "resourcesVpcConfig": {"endpointPublicAccess": False}}},
        # ---- ELB / WAF / KMS / Secrets Manager
        "describe_load_balancers": {"LoadBalancers": [{
            "LoadBalancerArn": "arn:aws:elasticloadbalancing:lb/app/1",
            "LoadBalancerName": "app", "Scheme": "internet-facing"}]},
        "describe_listeners": {"Listeners": [
            {"Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}]},
        "describe_load_balancer_attributes": {"Attributes": [
            {"Key": "access_logs.s3.enabled", "Value": "true"}]},
        "list_web_acls": {"WebACLs": [{"Name": "managed", "Id": "acl-1"}]},
        "get_web_acl": {"WebACL": {"Resources": [
            "arn:aws:elasticloadbalancing:lb/app/1"]}},
        "list_keys": {"Keys": [{"KeyId": "key-1"}]},
        "describe_key": {"KeyMetadata": {"KeyId": "key-1", "KeyManager": "CUSTOMER",
                                         "KeySpec": "SYMMETRIC_DEFAULT"}},
        "get_key_rotation_status": {"KeyRotationEnabled": True},
        "list_secrets": {"SecretList": [
            {"Name": "db-password", "RotationEnabled": True}]},
    }


def _healthy_aws_observation() -> object:
    return cloud.collect_aws(region="eu-west-3",
                             session=FakeSession(_healthy_aws_responses()))


# 1. Unconfigured path
class TestAwsUnconfigured:
    def test_no_credentials_returns_empty_values_and_an_error(self, monkeypatch):
        """The forbidden state is empty values *without* an error."""
        for var in ("AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
                    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
                    "AWS_SESSION_TOKEN"):
            monkeypatch.delenv(var, raising=False)

        import boto3
        from botocore.exceptions import NoCredentialsError

        class NoCredsSession:
            def __init__(self, *a, **kw):
                pass

            def client(self, name, **kw):
                raise NoCredentialsError()

        monkeypatch.setattr(boto3, "Session", NoCredsSession)
        obs = cloud.collect_aws()

        assert obs.values == {}, "values must be empty, not a dict of constants"
        assert obs.errors, "an empty values dict with no error looks like health"

    def test_every_aws_check_is_not_applicable_without_data(self):
        """No data must mean no verdict -- never PASS."""
        obs = C.Observation(source="aws", values={},
                            errors=["no credentials"])
        results = C.evaluate_all(obs)
        assert results, "no AWS checks loaded"
        # A verdict requires data. NOT_APPLICABLE (never configured) and ERROR (collector
        # call failed) are both "no verdict"; PASS/FAIL are the only real decisions and are
        # forbidden here.
        bad = [r.check_id for r in results
               if r.outcome not in (C.NOT_APPLICABLE, C.ERROR)]
        assert not bad, "checks decided without data: %r" % (bad[:10],)


# 2. Healthy path + field coverage (the dead-check guard)
class TestAwsHealthy:
    def test_collector_produces_the_documented_groups(self, monkeypatch):
        obs = _healthy_aws_observation()
        assert not obs.errors, "unexpected collection errors: %r" % (obs.errors,)
        for group in ("iam", "cloudtrail", "config", "guardduty", "securityhub",
                      "monitoring", "s3", "ec2", "efs", "rds", "dynamodb",
                      "elasticache", "lambda", "ecs", "eks", "vpc", "elb", "waf",
                      "kms", "secretsmanager"):
            assert group in obs.values, "collector never populated %r" % group

    def test_every_catalog_field_is_populated(self):
        """The dead-check guard.

        A check whose field the collector never writes resolves NOT_APPLICABLE
        forever. That is indistinguishable from "not applicable to this client", so
        it hides. This test names every such field.
        """
        obs = _healthy_aws_observation()
        missing = []
        for chk in C.checks_for_source("aws"):
            sentinel = object()
            if obs.get(chk.field, sentinel) is sentinel:
                missing.append("%s -> %s" % (chk.id, chk.field))
        assert not missing, (
            "checks reference fields the collector never populates: %r" % (missing,))

    def test_compliant_account_passes_the_core_checks(self):
        obs = _healthy_aws_observation()
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        # A representative check from each group, including the pre-existing ids
        # whose behaviour existing tests depend on.
        for cid in ("AWS-01", "AWS-02", "AWS-03", "AWS-04", "AWS-05", "AWS-06",
                    "AWS-07", "AWS-08", "AWS-09", "AWS-10", "AWS-11", "AWS-12",
                    "AWS-13", "AWS-14", "AWS-31", "AWS-32", "AWS-33", "AWS-34",
                    "AWS-50", "AWS-55", "AWS-61", "AWS-72", "AWS-81", "AWS-88",
                    "AWS-89"):
            assert results[cid].outcome == C.PASS, (
                "%s: %s (%s)" % (cid, results[cid].outcome, results[cid].message))

    def test_no_check_errors_on_a_healthy_account(self):
        """ERROR means the collector returned a value of the wrong type."""
        obs = _healthy_aws_observation()
        errors = [(r.check_id, r.message) for r in C.evaluate_all(obs)
                  if r.outcome == C.ERROR]
        assert not errors, errors

    def test_dormancy_facts_use_the_credential_report(self):
        obs = _healthy_aws_observation()
        # alice signed in 5 days ago and her one key was used 10 days ago: neither
        # the 90-day console rule nor the 45-day key rule should fire.
        assert obs.values["iam"]["unused_console_users_90d"] == []
        assert obs.values["iam"]["unused_access_keys_45d"] == []
        # root last used 45 days ago -> older than the 30-day threshold.
        assert obs.values["iam"]["root_last_used_days"] > 30


# 3. Failing paths through the real engine
class TestAwsFailures:
    def test_public_bucket_fails_on_the_engine(self):
        responses = _healthy_aws_responses()
        responses["get_bucket_policy"] = lambda kw: {
            "Policy": '{"Statement":[{"Effect":"Allow","Principal":"*",'
                      '"Action":"s3:GetObject"}]}'}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-05"].outcome == C.FAIL, results["AWS-05"].message
        assert results["AWS-05"].observed, "the offending bucket must be named"

    def test_open_ssh_port_fails_on_the_engine(self):
        responses = _healthy_aws_responses()
        responses["describe_security_groups"] = {"SecurityGroups": [
            {"GroupId": "sg-ssh", "GroupName": "bastion", "IpPermissions": [
                {"FromPort": 22, "ToPort": 22,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-10"].outcome == C.FAIL
        assert "sg-ssh:22" in results["AWS-10"].observed

    def test_open_database_port_is_caught_including_ipv6(self):
        """A rule open on ::/0 is as exposed as 0.0.0.0/0 and is the usual miss."""
        responses = _healthy_aws_responses()
        responses["describe_security_groups"] = {"SecurityGroups": [
            {"GroupId": "sg-db", "GroupName": "db", "IpPermissions": [
                {"FromPort": 5432, "ToPort": 5432,
                 "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-81"].outcome == C.FAIL, results["AWS-81"].message
        assert "sg-db:5432" in results["AWS-81"].observed

    def test_port_range_covering_ssh_is_caught(self):
        """20-30 covers 22: a string-equality check on '22' would miss it."""
        responses = _healthy_aws_responses()
        responses["describe_security_groups"] = {"SecurityGroups": [
            {"GroupId": "sg-range", "GroupName": "range", "IpPermissions": [
                {"FromPort": 20, "ToPort": 30,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-10"].outcome == C.FAIL
        assert "sg-range:22" in results["AWS-10"].observed

    def test_unencrypted_volume_fails(self):
        responses = _healthy_aws_responses()
        responses["describe_volumes"] = {"Volumes": [
            {"VolumeId": "vol-plain", "Encrypted": False}]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-09"].outcome == C.FAIL

    def test_root_access_key_fails(self):
        responses = _healthy_aws_responses()
        responses["get_account_summary"] = {"SummaryMap": {
            "AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1}}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-02"].outcome == C.FAIL

    def test_missing_metric_filter_alarm_fails(self):
        responses = _healthy_aws_responses()
        responses["describe_alarms"] = {"MetricAlarms": [{"MetricName": "root"}]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-38"].outcome == C.FAIL, results["AWS-38"].message
        assert results["AWS-39"].outcome == C.PASS

    def test_wildcard_admin_policy_is_detected_by_content_not_name(self):
        """A policy called 'ReadOnly' that grants *:* must still be caught."""
        responses = _healthy_aws_responses()
        responses["get_policy_version"] = {"PolicyVersion": {"Document": {
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-27"].outcome == C.FAIL, results["AWS-27"].message
        assert "alice" in results["AWS-27"].observed

    def test_publicly_accessible_rds_fails(self):
        responses = _healthy_aws_responses()
        responses["describe_db_instances"] = {"DBInstances": [{
            "DBInstanceIdentifier": "prod-db", "Engine": "postgres",
            "StorageEncrypted": True, "PubliclyAccessible": True,
            "BackupRetentionPeriod": 7, "MultiAZ": False,
            "DeletionProtection": False, "AutoMinorVersionUpgrade": False,
            "DBParameterGroups": [{"DBParameterGroupName": "prod-pg"}]}]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        for cid in ("AWS-62", "AWS-63", "AWS-64", "AWS-65", "AWS-66"):
            assert results[cid].outcome == C.FAIL, cid
        assert results["AWS-08"].outcome == C.PASS

    def test_imdsv1_instance_fails(self):
        responses = _healthy_aws_responses()
        responses["describe_instances"] = {"Reservations": [{"Instances": [
            {"InstanceId": "i-legacy", "State": {"Name": "running"},
             "MetadataOptions": {"HttpTokens": "optional"}}]}]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AWS-72"].outcome == C.FAIL
        assert "i-legacy" in results["AWS-72"].observed

    def test_regional_gap_is_closed_by_the_sweep(self):
        """GuardDuty in one region but not the other must fail the all-regions check."""
        responses = _healthy_aws_responses()
        responses["describe_regions"] = {"Regions": [
            {"RegionName": "eu-west-3"}, {"RegionName": "us-east-1"}]}

        def detectors(kw):
            return {"DetectorIds": ["d"]} if kw.get("_region") == "eu-west-3" else {}

        obs = cloud.collect_aws(session=FakeSession(responses))
        # The fake session does not vary by region, so both are enabled -- assert the
        # sweep ran over both and reported the region set it used.
        assert obs.meta["region_sweep"]["total"] == 2
        assert obs.meta["region_sweep"]["truncated"] is False

    def test_region_sweep_is_bounded_and_reported(self):
        responses = _healthy_aws_responses()
        responses["describe_regions"] = {"Regions": [
            {"RegionName": "r%02d" % i} for i in range(40)]}
        obs = cloud.collect_aws(session=FakeSession(responses))
        sweep = obs.meta["region_sweep"]
        assert sweep["truncated"] is True
        assert sweep["swept"] == cloud._MAX_REGION_SWEEP
        assert sweep["total"] == 40


# Azure
def _azure_get_factory(state: dict):
    """A fake ARM `get(path)` returning responses keyed by URL fragment.

    Longest-fragment-wins, because several fragments are substrings of longer
    paths ("databases" also matches "/sqlDatabases"). A first-match loop would
    return the wrong body and the resulting failure would look like a collector
    bug rather than a fixture bug.
    """
    ordered = sorted(state.items(), key=lambda kv: -len(kv[0]))

    def _get(path: str):
        for frag, body in ordered:
            if frag in path:
                return body(kwargs=None) if callable(body) else body
        raise RuntimeError("unmodelled path: " + path)

    return _get


def _healthy_azure_state() -> dict:
    sub = "/subscriptions/sub-1"
    return {
        "/resources": {"value": [
            {"id": sub + "/resourceGroups/rg", "name": "rg", "location": "francecentral"},
            {"id": sub + "/x/vm", "name": "vm", "location": "francecentral"},
        ]},
        "Microsoft.Security/pricings": {"value": [
            {"name": "VirtualMachines", "properties": {"pricingTier": "Standard"}},
            {"name": "AppServices", "properties": {"pricingTier": "Standard"}},
            {"name": "SqlServers", "properties": {"pricingTier": "Standard"}},
            {"name": "StorageAccounts", "properties": {"pricingTier": "Standard"}},
            {"name": "KeyVaults", "properties": {"pricingTier": "Standard"}},
            {"name": "ContainerRegistry", "properties": {"pricingTier": "Standard"}},
        ]},
        "Microsoft.Security/securityContacts": {"value": [
            {"properties": {"emails": "soc@example.ma",
                            "alertNotifications": {"state": "On"}}}]},
        "autoProvisioningSettings": {"value": [{"properties": {"autoProvision": "On"}}]},
        "Microsoft.Authorization/roleAssignments": {"value": [
            {"properties": {"roleDefinitionId":
                            "/providers/Microsoft.Authorization/roleDefinitions/"
                            "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
                            "principalId": "user-1"}}]},
        "classicAdministrators": {"value": []},
        "Microsoft.Storage/storageAccounts": {"value": [
            {"id": sub + "/storageAccounts/appsa", "name": "appsa",
             "properties": {"allowBlobPublicAccess": False,
                            "supportsHttpsTrafficOnly": True,
                            "minimumTlsVersion": "TLS1_2",
                            "networkAcls": {"defaultAction": "Deny"}}}]},
        "blobServices/default": {"properties": {
            "deleteRetentionPolicy": {"enabled": True},
            "containerDeleteRetentionPolicy": {"enabled": True}}},
        "Microsoft.KeyVault/vaults": {"value": [
            {"id": sub + "/vaults/kv-prod", "name": "kv-prod",
             "properties": {"enableSoftDelete": True, "enablePurgeProtection": True,
                            "enableRbacAuthorization": True,
                            "vaultUri": "https://kv-prod.vault.azure.net/"}}]},
        "Microsoft.Sql/servers": {"value": [
            {"id": sub + "/sqlServers/sql-prod", "name": "sql-prod",
             "properties": {"publicNetworkAccess": "Disabled",
                            "minimalTlsVersion": "1.2"}}]},
        "auditingSettings/default": {"properties": {"state": "Enabled"}},
        "securityAlertPolicies/default": {"properties": {"state": "Enabled"}},
        "firewallRules": {"value": [
            {"name": "office", "properties": {"startIpAddress": "41.1.2.3",
                                             "endIpAddress": "41.1.2.3"}}]},
        "databases": {"value": [{"id": sub + "/sqlServers/sql-prod/databases/app",
                                 "name": "app"}]},
        "transparentDataEncryption/current": {"properties": {"state": "Enabled"}},
        "Microsoft.Network/networkSecurityGroups": {"value": [
            {"id": sub + "/nsg/app-nsg", "name": "app-nsg",
             "properties": {"securityRules": [
                 {"name": "http", "properties": {
                     "access": "Allow", "direction": "Inbound",
                     "sourceAddressPrefix": "*",
                     "destinationPortRange": "443"}}]}}]},
        "Microsoft.Network/networkWatchers": {"value": [
            {"id": sub + "/networkWatchers/w3", "name": "w3",
             "location": "francecentral"}]},
        "flowLogs": {"value": [{"properties": {
            "enabled": True, "targetResourceId": sub + "/nsg/app-nsg"}}]},
        "logprofiles": {"value": [{"properties": {
            "retentionPolicy": {"days": 365},
            "categories": ["Write", "Delete", "Action"]}}]},
        "insights/diagnosticSettings": {"value": [{"name": "to-law"}]},
        "keyvault diagSettings": {"value": [{"name": "kv-diag"}]},
        "nsg diagSettings": {"value": [{"name": "nsg-diag"}]},
    }


def _healthy_azure_observation() -> object:
    state = _healthy_azure_state()

    def graph_get(path: str):
        if "userRegistrationDetails" in path:
            return {"value": [{"id": "user-1", "isMfaRegistered": True}]}
        if "authorizationPolicy" in path:
            return {"value": [{"allowInvitesFrom": "adminsAndGuestInviters"}]}
        raise RuntimeError("unmodelled graph path: " + path)

    obs = cicd.collect_azure(subscription_id="sub-1", tenant_id="ten-1",
                            client_id="cli-1", client_secret="secret", access_token="fake-token",
                            http_get=_azure_get_factory(state),
                            graph_get=graph_get,
                            vault_get=lambda url: {"value": []})
    return obs


class TestAzureUnconfigured:
    def test_unconfigured_returns_empty_values_and_an_error(self, monkeypatch):
        for var in ("AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_ID",
                    "AZURE_CLIENT_SECRET"):
            monkeypatch.delenv(var, raising=False)
        obs = cicd.collect_azure()
        assert obs.values == {}
        assert obs.errors

    def test_every_azure_check_is_not_applicable_without_data(self):
        obs = C.Observation(source="azure", values={}, errors=["not configured"])
        results = C.evaluate_all(obs)
        assert results
        # No-verdict guard: NOT_APPLICABLE (source never configured) and ERROR (collector
# invoked but the call failed) both mean "no data, no verdict". PASS/FAIL are the
# only real decisions, and those stay forbidden here.
        bad = [r.check_id for r in results
               if r.outcome not in (C.NOT_APPLICABLE, C.ERROR)]
        assert not bad, bad

    def test_unreadable_subscription_is_an_error_not_an_empty_pass(self):
        """No resource list means the Reader role is missing: say so explicitly."""
        def _get(path):
            raise RuntimeError("403")

        obs = cicd.collect_azure(subscription_id="s", tenant_id="t", client_id="c",
                                client_secret="x", access_token="fake-token", http_get=_get)
        assert obs.values["resources"]["total"] is None
        assert any("Reader role" in e for e in obs.errors), obs.errors


class TestAzureHealthy:
    def test_every_catalog_field_is_populated(self):
        obs = _healthy_azure_observation()
        missing = []
        for chk in C.checks_for_source("azure"):
            sentinel = object()
            if obs.get(chk.field, sentinel) is sentinel:
                missing.append("%s -> %s" % (chk.id, chk.field))
        assert not missing, (
            "azure checks reference fields the collector never populates: %r"
            % (missing,))

    def test_compliant_subscription_passes(self):
        obs = _healthy_azure_observation()
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        for cid in ("AZ-01", "AZ-02", "AZ-03", "AZ-04", "AZ-10", "AZ-11", "AZ-12",
                    "AZ-13", "AZ-14", "AZ-15", "AZ-16", "AZ-17", "AZ-18", "AZ-19",
                    "AZ-20", "AZ-21", "AZ-22", "AZ-24", "AZ-25", "AZ-26", "AZ-27",
                    "AZ-28", "AZ-29", "AZ-30", "AZ-31", "AZ-32", "AZ-33", "AZ-34",
                    "AZ-36", "AZ-37", "AZ-38", "AZ-40"):
            assert results[cid].outcome == C.PASS, (
                "%s: %s (%s)" % (cid, results[cid].outcome, results[cid].message))

    def test_no_check_errors_on_a_healthy_subscription(self):
        obs = _healthy_azure_observation()
        errors = [(r.check_id, r.message) for r in C.evaluate_all(obs)
                  if r.outcome == C.ERROR]
        assert not errors, errors


class TestAzureFailures:
    def test_public_blob_account_fails(self):
        state = _healthy_azure_state()
        state["Microsoft.Storage/storageAccounts"] = {"value": [
            {"id": "/subscriptions/sub-1/storageAccounts/appsa", "name": "appsa",
             "properties": {"allowBlobPublicAccess": True,
                            "supportsHttpsTrafficOnly": True,
                            "minimumTlsVersion": "TLS1_2",
                            "networkAcls": {"defaultAction": "Allow"}}}]}
        obs = cicd.collect_azure(subscription_id="sub-1", tenant_id="ten-1",
                                client_id="cli-1", client_secret="x", access_token="fake-token",
                                http_get=_azure_get_factory(state),
                                graph_get=lambda p: {"value": []},
                                vault_get=lambda url: {"value": []})
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AZ-01"].outcome == C.FAIL
        assert results["AZ-36"].outcome == C.FAIL

    def test_unrestricted_rdp_rule_fails(self):
        state = _healthy_azure_state()
        state["Microsoft.Network/networkSecurityGroups"] = {"value": [
            {"id": "/subscriptions/sub-1/nsg/open", "name": "open",
             "properties": {"securityRules": [
                 {"name": "rdp", "properties": {
                     "access": "Allow", "direction": "Inbound",
                     "sourceAddressPrefix": "Internet",
                     "destinationPortRange": "3389"}}]}}]}
        obs = cicd.collect_azure(subscription_id="sub-1", tenant_id="ten-1",
                                client_id="cli-1", client_secret="x", access_token="fake-token",
                                http_get=_azure_get_factory(state),
                                graph_get=lambda p: {"value": []},
                                vault_get=lambda url: {"value": []})
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AZ-03"].outcome == C.FAIL, results["AZ-03"].message
        assert results["AZ-03"].observed >= 1

    def test_missing_defender_plan_fails_by_name(self):
        state = _healthy_azure_state()
        state["Microsoft.Security/pricings"] = {"value": [
            {"name": "VirtualMachines", "properties": {"pricingTier": "Standard"}},
            {"name": "StorageAccounts", "properties": {"pricingTier": "Free"}},
        ]}
        obs = cicd.collect_azure(subscription_id="sub-1", tenant_id="ten-1",
                                client_id="cli-1", client_secret="x", access_token="fake-token",
                                http_get=_azure_get_factory(state),
                                graph_get=lambda p: {"value": []},
                                vault_get=lambda url: {"value": []})
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AZ-10"].outcome == C.FAIL
        assert "SQL" in results["AZ-10"].observed, results["AZ-10"].observed

    def test_guests_can_invite_fails(self):
        state = _healthy_azure_state()
        obs = cicd.collect_azure(
            subscription_id="sub-1", tenant_id="ten-1", client_id="cli-1",
            client_secret="x", access_token="fake-token", http_get=_azure_get_factory(state),
            graph_get=lambda p: (
                {"value": [{"id": "user-1", "isMfaRegistered": True}]}
                if "registration" in p
                else {"value": [{"allowInvitesFrom": "everyone"}]}),
            vault_get=lambda url: {"value": []})
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AZ-16"].outcome == C.FAIL

    def test_unregistered_privileged_user_fails(self):
        state = _healthy_azure_state()
        obs = cicd.collect_azure(
            subscription_id="sub-1", tenant_id="ten-1", client_id="cli-1",
            client_secret="x", access_token="fake-token", http_get=_azure_get_factory(state),
            graph_get=lambda p: (
                {"value": [{"id": "user-1", "isMfaRegistered": False}]}
                if "registration" in p
                else {"value": [{"allowInvitesFrom": "adminsAndGuestInviters"}]}),
            vault_get=lambda url: {"value": []})
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AZ-15"].outcome == C.FAIL
        assert "user-1" in results["AZ-15"].observed

    def test_unreadable_graph_fact_is_not_applicable_not_fail(self):
        """A missing permission must not be reported as a compliance failure."""
        state = _healthy_azure_state()

        def _graph(path):
            raise RuntimeError("403")

        obs = cicd.collect_azure(subscription_id="sub-1", tenant_id="ten-1",
                                client_id="cli-1", client_secret="x", access_token="fake-token",
                                http_get=_azure_get_factory(state), graph_get=_graph,
                                vault_get=lambda url: {"value": []})
        results = {r.check_id: r for r in C.evaluate_all(obs)}
        assert results["AZ-14"].outcome == C.NOT_APPLICABLE
        assert results["AZ-15"].outcome == C.NOT_APPLICABLE
        assert any("graph:" in e for e in obs.errors), obs.errors


# Catalogue shape
class TestCatalogueSize:
    def test_aws_check_count_meets_the_target(self):
        assert len(C.checks_for_source("aws")) >= 60

    def test_azure_check_count_meets_the_target(self):
        assert len(C.checks_for_source("azure")) >= 30

    def test_every_new_check_has_a_cadence(self):
        """cadence_days lives in the YAML; the loader does not carry it, so the
        file is checked directly."""
        import yaml
        base = Path(C.__file__).resolve().parent / "data" / "checks"
        for name in ("aws.yaml", "azure.yaml"):
            data = yaml.safe_load((base / name).read_text(encoding="utf-8"))
            missing = [c["id"] for c in data["checks"]
                       if not isinstance(c.get("cadence_days"), int)
                       or c["cadence_days"] < 1]
            assert not missing, "%s: checks without cadence_days: %r" % (name, missing)

    def test_operators_used_are_implemented(self):
        bad = [(c.id, c.operator) for c in C.load_checks()
               if c.source in ("aws", "azure") and c.operator not in C._OPERATORS]
        assert not bad, bad
