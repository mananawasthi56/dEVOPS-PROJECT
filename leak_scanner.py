
#!/usr/bin/env python3
"""
InfraGuard - AWS Resource Leak Detection

Read-only AWS resource scanner.
Never deletes, stops, releases, or modifies AWS resources.
"""

import argparse
import json
import sys
from datetime import datetime, timezone, timedelta

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def get_tags(resource):
    """Convert AWS tags into a dictionary."""
    return {
        tag["Key"]: tag["Value"]
        for tag in resource.get("Tags", [])
    }


def add_finding(
    findings,
    region,
    resource_type,
    resource_id,
    severity,
    reason,
    recommendation,
    details=None
):
    """Add a detected resource to findings."""

    findings.append({
        "region": region,
        "type": resource_type,
        "id": resource_id,
        "severity": severity,
        "reason": reason,
        "recommendation": recommendation,
        "details": details or {}
    })


def scan_region(region, older_than_days):
    """Scan AWS resources in a single region."""

    findings = []
    ec2 = boto3.client("ec2", region_name=region)

    # --------------------------------------------------
    # 1. Unattached EBS Volumes
    # --------------------------------------------------

    paginator = ec2.get_paginator("describe_volumes")

    for page in paginator.paginate(
        Filters=[
            {"Name": "status", "Values": ["available"]}
        ]
    ):
        for volume in page.get("Volumes", []):

            add_finding(
                findings,
                region,
                "unattached_ebs_volume",
                volume["VolumeId"],
                "MEDIUM",
                "EBS volume is available and not attached.",
                "Review backups and usage history before deletion.",
                {
                    "size_gib": volume.get("Size"),
                    "volume_type": volume.get("VolumeType"),
                    "state": volume.get("State"),
                    "created": str(volume.get("CreateTime")),
                    "tags": get_tags(volume)
                }
            )

    # --------------------------------------------------
    # 2. Unassociated Elastic IPs
    # describe_addresses does NOT use a paginator here.
    # --------------------------------------------------

    response = ec2.describe_addresses()

    for address in response.get("Addresses", []):

        if not address.get("AssociationId"):

            add_finding(
                findings,
                region,
                "unassociated_elastic_ip",
                address.get(
                    "AllocationId",
                    address.get("PublicIp", "unknown")
                ),
                "HIGH",
                "Elastic IP is allocated but not associated.",
                "Verify whether this public IP is still required.",
                {
                    "public_ip": address.get("PublicIp"),
                    "domain": address.get("Domain"),
                    "tags": get_tags(address)
                }
            )

    # --------------------------------------------------
    # 3. Old EBS Snapshots
    # --------------------------------------------------

    cutoff = datetime.now(timezone.utc) - timedelta(
        days=older_than_days
    )

    paginator = ec2.get_paginator("describe_snapshots")

    for page in paginator.paginate(OwnerIds=["self"]):

        for snapshot in page.get("Snapshots", []):

            start_time = snapshot.get("StartTime")

            if start_time and start_time < cutoff:

                add_finding(
                    findings,
                    region,
                    "old_ebs_snapshot",
                    snapshot["SnapshotId"],
                    "LOW",
                    f"Snapshot is older than {older_than_days} days.",
                    "Review retention policy and AMI dependencies before removal.",
                    {
                        "volume_id": snapshot.get("VolumeId"),
                        "volume_size_gib": snapshot.get("VolumeSize"),
                        "start_time": start_time.isoformat(),
                        "description": snapshot.get("Description"),
                        "tags": get_tags(snapshot)
                    }
                )

    # --------------------------------------------------
    # 4. Stopped EC2 Instances
    # --------------------------------------------------

    paginator = ec2.get_paginator("describe_instances")

    for page in paginator.paginate(
        Filters=[
            {
                "Name": "instance-state-name",
                "Values": ["stopped"]
            }
        ]
    ):

        for reservation in page.get("Reservations", []):

            for instance in reservation.get("Instances", []):

                add_finding(
                    findings,
                    region,
                    "stopped_ec2_instance",
                    instance["InstanceId"],
                    "LOW",
                    "Stopped EC2 may still incur EBS storage charges.",
                    "Check whether the instance is still required.",
                    {
                        "instance_type": instance.get("InstanceType"),
                        "launch_time": str(instance.get("LaunchTime")),
                        "availability_zone": instance.get(
                            "Placement", {}
                        ).get("AvailabilityZone"),
                        "tags": get_tags(instance)
                    }
                )

    return findings


def get_regions(session, selected_region, all_regions):
    """Get regions to scan."""

    if selected_region:
        return [selected_region]

    if all_regions:

        ec2 = session.client("ec2")

        response = ec2.describe_regions(
            AllRegions=False
        )

        return sorted([
            item["RegionName"]
            for item in response.get("Regions", [])
        ])

    if session.region_name:
        return [session.region_name]

    raise ValueError(
        "Set AWS region or use --all-regions."
    )


def main():

    parser = argparse.ArgumentParser(
        description="InfraGuard AWS Resource Leak Scanner"
    )

    parser.add_argument(
        "--region",
        default=None,
        help="Scan a specific AWS region."
    )

    parser.add_argument(
        "--all-regions",
        action="store_true",
        help="Scan all enabled AWS regions."
    )

    parser.add_argument(
        "--older-than-days",
        type=int,
        default=90,
        help="Snapshot age threshold. Default: 90 days."
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON output."
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Scanner is always read-only."
    )

    args = parser.parse_args()

    if args.older_than_days < 1:
        parser.error("--older-than-days must be at least 1.")

    if args.region and args.all_regions:
        parser.error(
            "Use --region OR --all-regions, not both."
        )

    session = boto3.Session()

    output = {
        "project": "InfraGuard",
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "regions_scanned": [],
        "findings": [],
        "errors": []
    }

    try:

        regions = get_regions(
            session,
            args.region,
            args.all_regions
        )

        for region in regions:

            try:

                region_findings = scan_region(
                    region,
                    args.older_than_days
                )

                output["regions_scanned"].append(region)
                output["findings"].extend(region_findings)

            except (BotoCoreError, ClientError) as exc:

                output["errors"].append({
                    "region": region,
                    "error": str(exc)
                })

        findings = output["findings"]

        output["summary"] = {
            "total_findings": len(findings),
            "high": sum(
                item["severity"] == "HIGH"
                for item in findings
            ),
            "medium": sum(
                item["severity"] == "MEDIUM"
                for item in findings
            ),
            "low": sum(
                item["severity"] == "LOW"
                for item in findings
            ),
            "regions_scanned": len(
                output["regions_scanned"]
            ),
            "regions_with_errors": len(
                output["errors"]
            )
        }

        if args.json:

            print(json.dumps(
                output,
                indent=2,
                default=str
            ))

        else:

            print("========== INFRAGUARD AWS SCAN ==========")

            print(
                "Regions scanned:",
                output["regions_scanned"]
            )

            print(
                "Total findings:",
                len(findings)
            )

            for finding in findings:

                print(
                    f"[{finding['severity']}] "
                    f"{finding['type']} | "
                    f"{finding['id']} | "
                    f"{finding['region']}"
                )

                print("Reason:", finding["reason"])
                print("Action:", finding["recommendation"])
                print()

            if not findings:
                print("No potential waste candidates found.")

            if output["errors"]:
                print("Region errors:", output["errors"])

        if output["errors"]:
            sys.exit(3)

    except (BotoCoreError, ClientError, ValueError) as exc:

        print(f"AWS scan failed: {exc}", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main()
