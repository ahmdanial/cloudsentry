"""Network security checks over security group rules."""

from __future__ import annotations

from typing import Any, Iterable

from cloudsentry.rules import Finding, check
from cloudsentry.snapshot import Snapshot

ADMIN_PORTS = (22, 3389)  # CIS 5.1–5.3 remote server administration ports
DATABASE_PORTS = (1433, 1521, 3306, 5432, 6379, 9200, 27017)
IPV4_ANY = "0.0.0.0/0"
IPV6_ANY = "::/0"


def _is_all_protocols(perm: dict[str, Any]) -> bool:
    return str(perm.get("IpProtocol")) == "-1"


def _is_tcp(perm: dict[str, Any]) -> bool:
    return str(perm.get("IpProtocol")).lower() in ("tcp", "6")


def covers_port(perm: dict[str, Any], port: int) -> bool:
    """True if the rule allows TCP traffic to ``port`` (or all protocols)."""
    if _is_all_protocols(perm):
        return True
    if not _is_tcp(perm):
        return False
    return perm.get("FromPort", 0) <= port <= perm.get("ToPort", 65535)


def covers_all_ports(perm: dict[str, Any]) -> bool:
    if _is_all_protocols(perm):
        return True
    return perm.get("FromPort") == 0 and perm.get("ToPort") == 65535


def world_sources(perm: dict[str, Any], ipv4: bool = True, ipv6: bool = True) -> list[str]:
    sources = []
    if ipv4 and any(r.get("CidrIp") == IPV4_ANY for r in perm.get("IpRanges", [])):
        sources.append(IPV4_ANY)
    if ipv6 and any(r.get("CidrIpv6") == IPV6_ANY for r in perm.get("Ipv6Ranges", [])):
        sources.append(IPV6_ANY)
    return sources


def _rule_evidence(perm: dict[str, Any], source: str, ports: list[int] | None = None) -> dict[str, Any]:
    rule = {
        "protocol": perm.get("IpProtocol"),
        "from_port": perm.get("FromPort"),
        "to_port": perm.get("ToPort"),
        "source": source,
    }
    if ports is not None:
        rule["exposed_ports"] = ports
    return rule


def _sg_arn(snapshot: Snapshot, region: str, group: dict[str, Any]) -> str:
    return f"arn:aws:ec2:{region}:{snapshot.account_id}:security-group/{group['GroupId']}"


def _sg_label(group: dict[str, Any]) -> str:
    return f"{group['GroupId']} ({group.get('GroupName', '')})"


def _port_exposure(
    snapshot: Snapshot, region: str, ports: tuple[int, ...], ipv4: bool, ipv6: bool, what: str
) -> Iterable[Finding]:
    for group in snapshot.get("ec2.security_groups", region):
        offending = []
        for perm in group.get("IpPermissions", []):
            exposed = [p for p in ports if covers_port(perm, p)]
            if exposed:
                offending += [_rule_evidence(perm, s, exposed) for s in world_sources(perm, ipv4, ipv6)]
        evidence = {"group_id": group["GroupId"], "vpc_id": group.get("VpcId"), "offending_rules": offending}
        arn = _sg_arn(snapshot, region, group)
        if offending:
            yield Finding.failed(arn, f"Security group {_sg_label(group)} exposes {what} to the internet", evidence)
        else:
            yield Finding.passed(arn, f"Security group {_sg_label(group)} does not expose {what}", evidence)


@check("CS-NET-001")
def sg_admin_ports_ipv4(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    return _port_exposure(snapshot, region, ADMIN_PORTS, ipv4=True, ipv6=False, what="SSH/RDP over IPv4")


@check("CS-NET-002")
def sg_admin_ports_ipv6(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    return _port_exposure(snapshot, region, ADMIN_PORTS, ipv4=False, ipv6=True, what="SSH/RDP over IPv6")


@check("CS-NET-006")
def sg_database_ports(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    return _port_exposure(snapshot, region, DATABASE_PORTS, ipv4=True, ipv6=True, what="database ports")


@check("CS-NET-005")
def sg_all_traffic(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for group in snapshot.get("ec2.security_groups", region):
        offending = [
            _rule_evidence(perm, source)
            for perm in group.get("IpPermissions", [])
            if covers_all_ports(perm)
            for source in world_sources(perm)
        ]
        evidence = {"group_id": group["GroupId"], "vpc_id": group.get("VpcId"), "offending_rules": offending}
        arn = _sg_arn(snapshot, region, group)
        if offending:
            yield Finding.failed(arn, f"Security group {_sg_label(group)} allows all traffic from the internet",
                                 evidence)
        else:
            yield Finding.passed(arn, f"Security group {_sg_label(group)} does not allow all traffic from the internet",
                                 evidence)


@check("CS-NET-004")
def default_sg_restricts_all(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for group in snapshot.get("ec2.security_groups", region):
        if group.get("GroupName") != "default":
            continue
        ingress = len(group.get("IpPermissions", []))
        egress = len(group.get("IpPermissionsEgress", []))
        evidence = {"group_id": group["GroupId"], "vpc_id": group.get("VpcId"),
                    "ingress_rule_count": ingress, "egress_rule_count": egress}
        arn = _sg_arn(snapshot, region, group)
        if ingress or egress:
            yield Finding.failed(
                arn, f"Default security group {group['GroupId']} in VPC {group.get('VpcId')} has "
                     f"{ingress} inbound and {egress} outbound rule(s)", evidence,
            )
        else:
            yield Finding.passed(arn, f"Default security group {group['GroupId']} restricts all traffic", evidence)


def _nacl_entry_covers(entry: dict[str, Any], port: int) -> bool:
    protocol = str(entry.get("Protocol"))
    if protocol == "-1":
        return True
    if protocol != "6":  # NACL protocols are numeric; 6 = TCP
        return False
    port_range = entry.get("PortRange") or {}
    return port_range.get("From", 0) <= port <= port_range.get("To", 65535)


def nacl_world_exposed_ports(nacl: dict[str, Any], ports: tuple[int, ...] = ADMIN_PORTS) -> list[dict[str, Any]]:
    """Ports reachable from any address, honouring NACL rule order.

    NACL rules are evaluated in ascending rule number and the first match wins.
    For traffic from an arbitrary internet address, only rules whose source is
    the whole address space (0.0.0.0/0 or ::/0) are guaranteed to match, so the
    first such rule covering a port decides whether that port is exposed.
    """
    ingress = sorted((e for e in nacl.get("Entries", []) if not e.get("Egress")),
                     key=lambda e: e.get("RuleNumber", 32767))
    exposed = []
    for family, any_source in (("CidrBlock", IPV4_ANY), ("Ipv6CidrBlock", IPV6_ANY)):
        for port in ports:
            first = next((e for e in ingress if e.get(family) == any_source and _nacl_entry_covers(e, port)), None)
            if first and first.get("RuleAction") == "allow":
                exposed.append({"port": port, "source": any_source, "rule_number": first.get("RuleNumber")})
    return exposed


@check("CS-NET-003")
def nacl_admin_ports(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for nacl in snapshot.get("ec2.network_acls", region):
        nacl_id = nacl["NetworkAclId"]
        arn = f"arn:aws:ec2:{region}:{snapshot.account_id}:network-acl/{nacl_id}"
        exposed = nacl_world_exposed_ports(nacl)
        evidence = {"network_acl_id": nacl_id, "vpc_id": nacl.get("VpcId"), "exposed": exposed}
        if exposed:
            ports = sorted({e["port"] for e in exposed})
            yield Finding.failed(arn, f"Network ACL {nacl_id} allows internet ingress to port(s) {ports}", evidence)
        else:
            yield Finding.passed(arn, f"Network ACL {nacl_id} does not allow internet ingress to SSH/RDP", evidence)


@check("CS-NET-007")
def instance_imdsv2(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for instance in snapshot.get("ec2.instances", region):
        if instance.get("State") in ("terminated", "shutting-down"):
            continue
        options = instance.get("MetadataOptions") or {}
        arn = f"arn:aws:ec2:{region}:{snapshot.account_id}:instance/{instance['InstanceId']}"
        evidence = {"instance_id": instance["InstanceId"], "state": instance.get("State"),
                    "HttpTokens": options.get("HttpTokens"), "HttpEndpoint": options.get("HttpEndpoint")}
        if options.get("HttpEndpoint") == "disabled" or options.get("HttpTokens") == "required":
            yield Finding.passed(arn, f"Instance {instance['InstanceId']} requires IMDSv2 (or IMDS is disabled)",
                                 evidence)
        else:
            yield Finding.failed(arn, f"Instance {instance['InstanceId']} allows IMDSv1", evidence)


@check("CS-NET-008")
def vpc_flow_logs(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    flow_logs = snapshot.get("ec2.flow_logs", region)
    for vpc in snapshot.get("ec2.vpcs", region):
        vpc_id = vpc["VpcId"]
        active = [f for f in flow_logs if f.get("ResourceId") == vpc_id and f.get("FlowLogStatus") == "ACTIVE"]
        arn = f"arn:aws:ec2:{region}:{snapshot.account_id}:vpc/{vpc_id}"
        evidence = {"vpc_id": vpc_id, "is_default": vpc.get("IsDefault"), "active_flow_logs": len(active)}
        if active:
            yield Finding.passed(arn, f"VPC {vpc_id} has flow logging enabled", evidence)
        else:
            yield Finding.failed(arn, f"VPC {vpc_id} has no active flow log", evidence)
