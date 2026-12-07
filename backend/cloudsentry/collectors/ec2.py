"""EC2 / VPC collector (regional).

Datasets (per region):
- ec2.security_groups          DescribeSecurityGroups records
- ec2.network_acls             DescribeNetworkAcls records
- ec2.instances                instance id, state and metadata options
- ec2.vpcs                     VPC id and default flag
- ec2.flow_logs                flow log resource id and status
- ec2.ebs_encryption_by_default  bool
"""

from __future__ import annotations

import boto3

from cloudsentry.aws.session import CLIENT_CONFIG
from cloudsentry.collectors.base import CollectorContext
from cloudsentry.snapshot import Snapshot, is_error

SERVICE = "ec2"


def collect_ec2(session: boto3.Session, snapshot: Snapshot, ctx: CollectorContext, region: str) -> None:
    ec2 = session.client("ec2", region_name=region, config=CLIENT_CONFIG)

    def paginate(api: str, operation: str, key: str):
        return ctx.paginate(SERVICE, region, f"ec2:{api}", ec2, operation, key)

    snapshot.put("ec2.security_groups", paginate("DescribeSecurityGroups", "describe_security_groups",
                                                 "SecurityGroups"), region)
    snapshot.put("ec2.network_acls", paginate("DescribeNetworkAcls", "describe_network_acls", "NetworkAcls"), region)

    reservations = paginate("DescribeInstances", "describe_instances", "Reservations")
    if not is_error(reservations):
        reservations = [
            {
                "InstanceId": i["InstanceId"],
                "State": i.get("State", {}).get("Name"),
                "MetadataOptions": i.get("MetadataOptions", {}),
            }
            for r in reservations
            for i in r.get("Instances", [])
        ]
    snapshot.put("ec2.instances", reservations, region)

    vpcs = paginate("DescribeVpcs", "describe_vpcs", "Vpcs")
    if not is_error(vpcs):
        vpcs = [{"VpcId": v["VpcId"], "IsDefault": v.get("IsDefault", False)} for v in vpcs]
    snapshot.put("ec2.vpcs", vpcs, region)

    flow_logs = paginate("DescribeFlowLogs", "describe_flow_logs", "FlowLogs")
    if not is_error(flow_logs):
        flow_logs = [{"ResourceId": f.get("ResourceId"), "FlowLogStatus": f.get("FlowLogStatus")} for f in flow_logs]
    snapshot.put("ec2.flow_logs", flow_logs, region)

    snapshot.put(
        "ec2.ebs_encryption_by_default",
        ctx.call(SERVICE, region, "ec2:GetEbsEncryptionByDefault",
                 lambda: ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]),
        region,
    )
