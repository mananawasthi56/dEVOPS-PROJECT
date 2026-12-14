import argparse
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone

import boto3

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "scripts" / "leak_scanner.py"
LOG_DIR = ROOT / "logs"
AUDIT_FILE = LOG_DIR / "remediation_audit.jsonl"

MIN_AGE_DAYS = 7


def audit(resource_id, region, status, message):
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    record = {
        "resource_id": resource_id,
        "region": region,
        "status": status,
        "message": message,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    with AUDIT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")


def scan(region):
    result = subprocess.run(
        [
            sys.executable,
            str(SCANNER),
            "--region", region,
            "--json"
        ],
        capture_output=True,
        text=True,
        timeout=300
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout)

    data = json.loads(result.stdout)

    if data.get("errors"):
        raise RuntimeError("Scanner errors detected. Remediation stopped.")

    return data.get("findings", [])


def remediate(volume_id, region, dry_run):
    ec2 = boto3.client("ec2", region_name=region)

    response = ec2.describe_volumes(VolumeIds=[volume_id])

    if not response.get("Volumes"):
        return "SKIPPED", "Volume not found."

    volume = response["Volumes"][0]

    if volume["State"] != "available":
        return "SKIPPED", "Volume is not available."

    if volume.get("Attachments"):
        return "SKIPPED", "Volume is attached."

    tags = {
        tag["Key"]: tag["Value"]
        for tag in volume.get("Tags", [])
    }

    if tags.get("InfraGuard:Protected", "").lower() == "true":
        return "SKIPPED", "Protected volume."

    if tags.get("InfraGuard:AutoRemediate", "").lower() != "true":
        return "SKIPPED", "Missing AutoRemediate=true opt-in tag."

    created = volume["CreateTime"]
    age_days = (datetime.now(timezone.utc) - created).days

    if age_days < MIN_AGE_DAYS:
        return "SKIPPED", f"Volume is only {age_days} days old."

    if dry_run:
        return "DRY_RUN", (
            f"Eligible for remediation. Age: {age_days} days. "
            "Snapshot and deletion proposed."
        )

    snapshot = ec2.create_snapshot(
        VolumeId=volume_id,
        Description=f"InfraGuard backup before remediation: {volume_id}",
        TagSpecifications=[
            {
                "ResourceType": "snapshot",
                "Tags": [
                    {"Key": "Name", "Value": f"InfraGuard-backup-{volume_id}"},
                    {"Key": "Project", "Value": "InfraGuard"},
                    {"Key": "Purpose", "Value": "Pre-remediation backup"}
                ]
            }
        ]
    )

    snapshot_id = snapshot["SnapshotId"]

    ec2.get_waiter("snapshot_completed").wait(
        SnapshotIds=[snapshot_id],
        WaiterConfig={"Delay": 15, "MaxAttempts": 120}
    )

    # Recheck volume state and tags immediately before deletion.
    check = ec2.describe_volumes(
        VolumeIds=[volume_id]
    )["Volumes"][0]

    check_tags = {
        tag["Key"]: tag["Value"]
        for tag in check.get("Tags", [])
    }

    if (
        check["State"] != "available"
        or check.get("Attachments")
        or check_tags.get("InfraGuard:Protected", "").lower() == "true"
        or check_tags.get("InfraGuard:AutoRemediate", "").lower() != "true"
    ):
        return "BACKUP_CREATED", (
            f"Safety check failed. Volume not deleted. Snapshot: {snapshot_id}"
        )

    ec2.delete_volume(VolumeId=volume_id)

    return "REMEDIATED", (
        f"Volume deleted after completed snapshot {snapshot_id}"
    )


def main():
    parser = argparse.ArgumentParser(
        description="InfraGuard EBS Remediation Engine"
    )

    parser.add_argument("--region", default="ap-south-1")
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Execute approved automatic remediation"
    )

    args = parser.parse_args()
    dry_run = not args.execute

    print("\n========== INFRAGUARD EBS REMEDIATION ==========")
    print("Mode:", "DRY RUN" if dry_run else "AUTOMATIC EXECUTION")

    findings = scan(args.region)

    ebs_findings = [
        item for item in findings
        if item.get("type") == "unattached_ebs_volume"
    ]

    print("Unattached EBS findings:", len(ebs_findings))

    for finding in ebs_findings:
        volume_id = finding.get("id")
        region = finding.get("region")

        if not volume_id or not region:
            continue

        try:
            status, message = remediate(
                volume_id, region, dry_run
            )
        except Exception as error:
            status, message = "ERROR", str(error)

        print(f"\n[{status}] {volume_id}")
        print(message)

        audit(volume_id, region, status, message)

    print("\nAudit log:", AUDIT_FILE)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Remediation stopped:", error)
        sys.exit(1)