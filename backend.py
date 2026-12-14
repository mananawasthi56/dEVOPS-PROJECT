
import json
import re
import html
import urllib.request
from urllib.parse import urlparse, parse_qs
from http.server import HTTPServer, SimpleHTTPRequestHandler

import boto3

from scripts.leak_scanner import scan_region


REGION = "ap-south-1"

NAGIOS_URL = (
    "http://3.109.138.50/nagios4/cgi-bin/status.cgi?host=all"
)


class DashboardHandler(SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory="dashboard", **kwargs)

    def send_json(self, data, status=200):
        body = json.dumps(data, default=str).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

        self.wfile.write(body)

    def get_nagios_page(self, url):
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "InfraGuard-Dashboard/1.0"
            }
        )

        with urllib.request.urlopen(request, timeout=15) as response:
            return response.read().decode("utf-8", "replace")

    def do_GET(self):

        # ==========================================
        # AWS LEAK SCANNER
        # ==========================================

        if self.path == "/api/aws/leaks":

            try:
                findings = scan_region(REGION, 90)

                summary = {
                    "total_findings": len(findings),
                    "high": sum(
                        f["severity"] == "HIGH" for f in findings
                    ),
                    "medium": sum(
                        f["severity"] == "MEDIUM" for f in findings
                    ),
                    "low": sum(
                        f["severity"] == "LOW" for f in findings
                    ),
                    "regions_scanned": 1
                }

                self.send_json({
                    "status": "success",
                    "region": REGION,
                    "summary": summary,
                    "findings": findings
                })

            except Exception as error:
                self.send_json({
                    "status": "error",
                    "message": str(error)
                }, 500)

        # ==========================================
        # AWS EC2 + EBS INVENTORY
        # ==========================================

        elif self.path == "/api/aws/inventory":

            try:
                ec2 = boto3.client(
                    "ec2",
                    region_name=REGION
                )

                instance_data = []

                reservations = ec2.describe_instances()["Reservations"]

                for reservation in reservations:

                    for instance in reservation["Instances"]:

                        tags = {
                            tag["Key"]: tag["Value"]
                            for tag in instance.get("Tags", [])
                        }

                        instance_data.append({
                            "id": instance["InstanceId"],
                            "name": tags.get("Name", "Unnamed"),
                            "type": instance["InstanceType"],
                            "state": instance["State"]["Name"],
                            "public_ip": instance.get(
                                "PublicIpAddress", "-"
                            ),
                            "private_ip": instance.get(
                                "PrivateIpAddress", "-"
                            ),
                            "az": instance["Placement"]["AvailabilityZone"]
                        })

                # EBS inventory
                volume_data = []

                volumes = ec2.describe_volumes()["Volumes"]

                for volume in volumes:

                    attachments = volume.get("Attachments", [])

                    volume_data.append({
                        "id": volume["VolumeId"],
                        "size_gb": volume["Size"],
                        "state": volume["State"],
                        "type": volume["VolumeType"],
                        "az": volume["AvailabilityZone"],
                        "encrypted": volume["Encrypted"],
                        "attached_instance": (
                            attachments[0]["InstanceId"]
                            if attachments else "Unattached"
                        )
                    })

                summary = {
                    "total_instances": len(instance_data),

                    "running_instances": sum(
                        i["state"] == "running"
                        for i in instance_data
                    ),

                    "stopped_instances": sum(
                        i["state"] == "stopped"
                        for i in instance_data
                    ),

                    "total_volumes": len(volume_data),

                    "attached_volumes": sum(
                        v["state"] == "in-use"
                        for v in volume_data
                    ),

                    "available_volumes": sum(
                        v["state"] == "available"
                        for v in volume_data
                    ),

                    "total_storage_gb": sum(
                        v["size_gb"]
                        for v in volume_data
                    )
                }

                self.send_json({
                    "status": "success",
                    "region": REGION,
                    "summary": summary,
                    "instances": instance_data,
                    "volumes": volume_data
                })

            except Exception as error:
                self.send_json({
                    "status": "error",
                    "message": str(error)
                }, 500)

        # ==========================================
        # NAGIOS HOST + SERVICE SUMMARY
        # ==========================================

        elif self.path == "/api/nagios/status":

            try:
                page = self.get_nagios_page(NAGIOS_URL)

                text = html.unescape(
                    re.sub(r"<[^>]+>", " ", page)
                )

                text = re.sub(r"\s+", " ", text)

                h = re.search(
                    r"Host Status Totals\s+Up\s+Down\s+Unreachable\s+Pending\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
                    text,
                    re.I
                )

                s = re.search(
                    r"Service Status Totals\s+Ok\s+Warning\s+Unknown\s+Critical\s+Pending\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
                    text,
                    re.I
                )

                if not h or not s:
                    raise ValueError(
                        "Nagios status totals could not be parsed"
                    )

                self.send_json({
                    "status": "success",

                    "hosts": dict(zip(
                        ["up", "down", "unreachable", "pending"],
                        map(int, h.groups())
                    )),

                    "services": dict(zip(
                        ["ok", "warning", "unknown", "critical", "pending"],
                        map(int, s.groups())
                    ))
                })

            except Exception as error:
                self.send_json({
                    "status": "error",
                    "message": str(error)
                }, 502)

        # ==========================================
        # NAGIOS INDIVIDUAL SERVICES
        # ==========================================

        elif self.path == "/api/nagios/services":

            try:
                services_url = (
                    NAGIOS_URL + "&servicestatustypes=31"
                )

                page = self.get_nagios_page(services_url)

                # Find individual Nagios service links
                pattern = re.compile(
                    r"""<a[^>]+href=["']([^"']*extinfo\.cgi\?type=2[^"']*)["'][^>]*>(.*?)</a>""",
                    re.I | re.S
                )

                matches = [m for m in pattern.finditer(page) if html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()]

                service_data = []

                for index, match in enumerate(matches):

                    link = html.unescape(match.group(1))

                    name = html.unescape(
                        re.sub(
                            r"<[^>]+>",
                            "",
                            match.group(2)
                        )
                    ).strip()

                    # Extract hostname from URL
                    query = parse_qs(urlparse(link).query)

                    host = query.get(
                        "host",
                        ["Unknown"]
                    )[0]

                    # Extract section until next service link
                    end = (
                        matches[index + 1].start()
                        if index + 1 < len(matches)
                        else len(page)
                    )

                    section = page[match.end():end]

                    # Detect service status
                    status_match = re.search(
                        r"""class=["']status(OK|WARNING|CRITICAL|UNKNOWN)["']""",
                        section,
                        re.I
                    )

                    status = (
                        status_match.group(1).upper()
                        if status_match
                        else "UNKNOWN"
                    )

                    # Extract status information
                    info = ""

                    if status_match:

                        remaining = section[status_match.end():]

                        cells = re.findall(
                            r"<td[^>]*>(.*?)</td>",
                            remaining,
                            re.I | re.S
                        )

                        if cells:

                            info = html.unescape(
                                re.sub(
                                    r"<[^>]+>",
                                    " ",
                                    cells[-1]
                                )
                            )

                            info = re.sub(
                                r"\s+",
                                " ",
                                info
                            ).strip()

                    service_data.append({
                        "host": host,
                        "name": name,
                        "status": status,
                        "information": info
                    })

                self.send_json({
                    "status": "success",
                    "services": service_data
                })

            except Exception as error:
                self.send_json({
                    "status": "error",
                    "message": str(error)
                }, 502)

        # ==========================================
        # DEFAULT STATIC FILE HANDLER
        # ==========================================

        else:
            super().do_GET()


# ==========================================
# START DASHBOARD SERVER
# ==========================================

server = HTTPServer(
    ("127.0.0.1", 8000),
    DashboardHandler
)

print("====================================")
print("        INFRAGUARD DASHBOARD")
print("====================================")
print("Dashboard:   http://127.0.0.1:8000")
print("AWS Leaks:   http://127.0.0.1:8000/api/aws/leaks")
print("Inventory:   http://127.0.0.1:8000/api/aws/inventory")
print("Nagios:      http://127.0.0.1:8000/api/nagios/status")
print("Services:    http://127.0.0.1:8000/api/nagios/services")
print("====================================")

server.serve_forever()
