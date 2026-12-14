# InfraGuard — AWS Monitoring, Leak Detection & Auto-Remediation
#github repo - https://github.com/mananawasthi56/dEVOPS-PROJECT
InfraGuard provisions a small AWS lab, configures Nagios monitoring, scans for potentially wasteful AWS resources, and supports controlled Ansible remediation.

## Repository layout
- `terraform/`: VPC, public subnets, security groups, EC2 monitoring/web instances, launch template, Auto Scaling Group and CPU scaling policy.
- `ansible/`: Nagios server, NRPE agent, disk cleanup and service restart playbooks.
- `nagios/`: custom check plugin and event handler.
- `scripts/`: AWS leak scanner (read-only by default).
- `inventories/`: example inventory.
- `docs/`: deployment and safety notes.

## Prerequisites
- AWS account and configured AWS CLI credentials (`aws configure` or an IAM role)
- Terraform >= 1.5
- Ansible >= 2.14
- Python >= 3.10 and `boto3`
- SSH access to the EC2 instances

## Safe build order
1. Review `terraform/variables.tf` and set your SSH CIDR.
2. Run `terraform fmt -recursive`, `terraform init`, `terraform validate`, and `terraform plan`.
3. Inspect the plan and estimated costs. Only then run `terraform apply`.
4. Copy the Terraform output IPs into `inventories/hosts.ini`.
5. Run the Ansible playbooks.
6. Run the leak scanner in `--dry-run` mode first.
7. Enable Nagios event-handler remediation only after testing in a disposable environment.

## Terraform commands
```bash
cd terraform
terraform fmt -recursive
terraform init
terraform validate
terraform plan
# Only after reviewing the plan and costs:
terraform apply
```

## Ansible commands
```bash
ansible-inventory -i inventories/hosts.ini --graph
ansible-playbook -i inventories/hosts.ini ansible/site.yml
```

## Leak scanner
```bash
python -m pip install -r requirements.txt
python scripts/leak_scanner.py --region ap-south-1 --dry-run
```
The scanner is read-only unless an explicit destructive flag is supplied. The initial scaffold intentionally does not implement automatic deletion. Review and extend cleanup logic only after testing and adding approval controls.

## Cleanup
```bash
cd terraform
terraform destroy
```
Check the AWS console for retained snapshots, S3 objects, and any resources created outside this Terraform state.

## Security notes
- Restrict `ssh_allowed_cidr` to your own public IP `/32`; do not use `0.0.0.0/0` for SSH.
- Do not commit private keys, AWS credentials, Terraform state, or `.tfvars` files.
- This is a learning scaffold, not a production-ready security baseline.
- The leak scanner reports candidates; it does not delete resources.
