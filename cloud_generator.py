"""
Cloud Provider Configuration Generator
Generates AWS (Terraform, CloudFormation), Azure (ARM), and GCP configurations.
"""

from datetime import datetime
import ipaddress
import re

def _validated_cloud_plan(results, base_network, aws=False):
    base = ipaddress.IPv4Network(base_network, strict=False)
    if aws and not 16 <= base.prefixlen <= 28:
        raise ValueError("AWS VPC prefix must be /16–/28.")
    normalized, seen, labels = [], [], set()
    for item in results:
        net = ipaddress.IPv4Network(str(item['network_id']) + '/' + str(item['prefix']).lstrip('/'), strict=False)
        if not net.subnet_of(base) or any(net.overlaps(other) for other in seen):
            raise ValueError("Cloud subnets must be non-overlapping and inside the base network.")
        if aws and not 16 <= net.prefixlen <= 28:
            raise ValueError("AWS subnet prefix must be /16–/28; smaller LAN subnets cannot be exported directly.")
        name = str(item['department'])
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9 _-]{0,63}', name):
            raise ValueError("Cloud export names must start with a letter and contain only letters, numbers, spaces, _ or -.")
        label = name.replace(' ', '_').replace('-', '_').lower()
        if label in labels:
            raise ValueError("Cloud resource names must be unique after normalization.")
        labels.add(label)
        seen.append(net)
        normalized.append({**item, 'network_id': str(net.network_address), 'prefix': '/' + str(net.prefixlen)})
    return normalized, str(base)




def generate_aws_terraform(results: list, base_network: str, region: str = "us-east-1") -> str:
    """
    Generate AWS VPC infrastructure as Terraform code.
    Creates VPC, subnets, security groups, and route tables.
    """
    results, base_network = _validated_cloud_plan(results, base_network, aws=True)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    # Parse base network for VPC CIDR
    try:
        base_net = ipaddress.ip_network(base_network, strict=False)
        vpc_cidr = str(base_net.network_address) + "/" + str(base_net.prefixlen)
    except:
        vpc_cidr = "192.168.0.0/16"

    # Calculate VPC larger CIDR (usually /16 or /24 depending on base)
    base_prefix = int(base_network.split('/')[1]) if '/' in base_network else 24
    vpc_prefix = min(16, base_prefix)
    vpc_cidr = str(ipaddress.IPv4Network(base_network, strict=False))

    lines = [
        "# ════════════════════════════════════════════════════════════════════",
        "# SubnetMaster AI — AWS Terraform Configuration",
        f"# Generated: {now}",
        "# Provider: AWS",
        "# ════════════════════════════════════════════════════════════════════",
        "",
        'terraform {',
        '  required_providers {',
        '    aws = {',
        '      source  = "hashicorp/aws"',
        '      version = "~> 5.0"',
        '    }',
        '  }',
        '}',
        "",
        'provider "aws" {',
        f'  region = "{region}"',
        '}',
        "",
        '// ════════════════════════════════════════════════════════════════════',
        '// VPC Configuration',
        '// ════════════════════════════════════════════════════════════════════',
        '',
        'resource "aws_vpc" "main" {',
        f'  cidr_block           = "{vpc_cidr}"',
        '  enable_dns_hostnames = true',
        '  enable_dns_support   = true',
        '  tags = {',
        '    Name = "SubnetMaster-VPC"',
        '  }',
        '}',
        '',
        'resource "aws_internet_gateway" "main" {',
        '  vpc_id = aws_vpc.main.id',
        '  tags = {',
        '    Name = "SubnetMaster-IGW"',
        '  }',
        '}',
        '',
    ]

    # Subnets
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('// Subnet Configuration')
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('')

    azs = [region + suffix for suffix in ("a", "b", "c")]

    for i, res in enumerate(results):
        dep_safe = res['department'].replace(" ", "_").replace("-", "_").lower()
        az = azs[i % len(azs)]

        # Determine if public subnet (has "public" or "dmz" in name)
        is_public = "public" in dep_safe.lower() or "dmz" in dep_safe.lower()

        lines.append(f'resource "aws_subnet" "{dep_safe}" {{')
        lines.append(f'  vpc_id                  = aws_vpc.main.id')
        lines.append(f'  cidr_block              = "{res["network_id"]}{res["prefix"]}"')
        lines.append(f'  availability_zone       = "{az}"')
        lines.append(f'  map_public_ip_on_launch = {"true" if is_public else "false"}')
        lines.append('  tags = {')
        lines.append(f'    Name = "{res["department"]}-Subnet"')
        lines.append(f'    Department = "{res["department"]}"')
        lines.append('  }')
        lines.append('}')
        lines.append('')

    # Security Groups
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('// Security Groups')
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('')

    for res in results:
        dep_safe = res['department'].replace(" ", "_").replace("-", "_").lower()

        lines.append(f'resource "aws_security_group" "{dep_safe}" {{')
        lines.append(f'  name        = "{res["department"].upper()}_SG"')
        lines.append(f'  description = "Security group for {res["department"]} department"')
        lines.append(f'  vpc_id      = aws_vpc.main.id')
        lines.append('  tags = {')
        lines.append(f'    Name = "{res["department"]}-SG"')
        lines.append('  }')
        lines.append('}')
        lines.append('')

        # Add default ingress rule for the subnet
        lines.append(f'// Allow traffic within {res["department"]} subnet')
        lines.append(f'resource "aws_vpc_security_group_ingress_rule" "{dep_safe}_internal" {{')
        lines.append(f'  security_group_id = aws_security_group.{dep_safe}.id')
        lines.append(f'  cidr_ipv4         = "{res["network_id"]}{res["prefix"]}"')
        lines.append(f'  ip_protocol       = "-1"')
        lines.append('}')
        lines.append('')

    # Route Table
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('// Route Tables')
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('')

    lines.append('resource "aws_route_table" "public" {')
    lines.append('  vpc_id = aws_vpc.main.id')
    lines.append('')
    lines.append('  route {')
    lines.append('    cidr_block = "0.0.0.0/0"')
    lines.append('    gateway_id = aws_internet_gateway.main.id')
    lines.append('  }')
    lines.append('')
    lines.append('  tags = {')
    lines.append('    Name = "SubnetMaster-Public-RT"')
    lines.append('  }')
    lines.append('}')
    lines.append('')

    # Associate public subnets
    lines.append('// Route Table Associations')
    for res in results:
        dep_safe = res['department'].replace(" ", "_").replace("-", "_").lower()
        is_public = "public" in dep_safe.lower() or "dmz" in dep_safe.lower()
        if is_public:
            lines.append(f'resource "aws_route_table_association" "{dep_safe}_assoc" {{')
            lines.append(f'  subnet_id      = aws_subnet.{dep_safe}.id')
            lines.append(f'  route_table_id = aws_route_table.public.id')
            lines.append('}')
            lines.append('')

    # Outputs
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('// Outputs')
    lines.append('// ════════════════════════════════════════════════════════════════════')
    lines.append('')
    lines.append('output "vpc_id" {')
    lines.append('  value = aws_vpc.main.id')
    lines.append('}')
    lines.append('')
    lines.append('output "vpc_cidr" {')
    lines.append('  value = aws_vpc.main.cidr_block')
    lines.append('}')
    lines.append('')
    lines.append('output "subnet_ids" {')
    lines.append('  value = {')
    for res in results:
        dep_safe = res['department'].replace(" ", "_").replace("-", "_").lower()
        lines.append(f'    {dep_safe} = aws_subnet.{dep_safe}.id')
    lines.append('  }')
    lines.append('}')

    return "\n".join(lines)


def generate_aws_cloudformation(results: list, base_network: str, region: str = "us-east-1") -> str:
    """
    Generate AWS VPC infrastructure as CloudFormation YAML.
    """
    results, base_network = _validated_cloud_plan(results, base_network, aws=True)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    # Parse base network
    try:
        base_net = ipaddress.ip_network(base_network, strict=False)
        vpc_cidr = str(base_net.network_address) + "/16"
    except:
        vpc_cidr = "192.168.0.0/16"

    lines = [
        "AWSTemplateFormatVersion: '2010-09-09'",
        f"Description: 'SubnetMaster AI - AWS VPC and Subnets - Generated {now}'",
        "",
        "Resources:",
        "  # VPC",
        "  VPC:",
        "    Type: AWS::EC2::VPC",
        "    Properties:",
        f"      CidrBlock: {vpc_cidr}",
        "      EnableDnsHostnames: true",
        "      EnableDnsSupport: true",
        "      Tags:",
        "        - Key: Name",
        "          Value: SubnetMaster-VPC",
        "",
        "  # Internet Gateway",
        "  InternetGateway:",
        "    Type: AWS::EC2::InternetGateway",
        "    Properties:",
        "      Tags:",
        "        - Key: Name",
        "          Value: SubnetMaster-IGW",
        "",
        "  AttachGateway:",
        "    Type: AWS::EC2::VPCGatewayAttachment",
        "    Properties:",
        "      VpcId: !Ref VPC",
        "      InternetGatewayId: !Ref InternetGateway",
        "",
    ]

    # Subnets
    azs = [region + suffix for suffix in ("a", "b", "c")]

    for i, res in enumerate(results):
        dep_safe = res['department'].replace(" ", "").replace("-", "")
        az = azs[i % len(azs)]

        lines.append(f"  # {res['department']} Subnet")
        lines.append(f"  {dep_safe}Subnet:")
        lines.append(f"    Type: AWS::EC2::Subnet")
        lines.append(f"    Properties:")
        lines.append(f"      VpcId: !Ref VPC")
        lines.append(f"      CidrBlock: {res['network_id']}{res['prefix']}")
        lines.append(f"      AvailabilityZone: {az}")
        lines.append(f"      MapPublicIpOnLaunch: false")
        lines.append(f"      Tags:")
        lines.append(f"        - Key: Name")
        lines.append(f"          Value: {res['department']}-Subnet")
        lines.append("")

    # Security Groups
    for res in results:
        dep_safe = res['department'].replace(" ", "").replace("-", "")

        lines.append(f"  # {res['department']} Security Group")
        lines.append(f"  {dep_safe}SecurityGroup:")
        lines.append(f"    Type: AWS::EC2::SecurityGroup")
        lines.append(f"    Properties:")
        lines.append(f"      GroupDescription: Security group for {res['department']}")
        lines.append(f"      VpcId: !Ref VPC")
        lines.append(f"      SecurityGroupIngress:")
        lines.append(f"        - IpProtocol: -1")
        lines.append(f"          CidrIp: {res['network_id']}{res['prefix']}")
        lines.append(f"      Tags:")
        lines.append(f"        - Key: Name")
        lines.append(f"          Value: {res['department']}-SG")
        lines.append("")

    # Outputs
    lines.append("Outputs:")
    lines.append("  VPCId:")
    lines.append("    Description: VPC ID")
    lines.append("    Value: !Ref VPC")
    lines.append("")
    lines.append("  VPCCidr:")
    lines.append("    Description: VPC CIDR")
    lines.append("    Value: !GetAtt VPC.CidrBlock")

    return "\n".join(lines)


def generate_azure_arm(results: list, base_network: str, location: str = "eastus") -> str:
    """
    Generate Azure Virtual Network as ARM Template (JSON).
    """
    results, base_network = _validated_cloud_plan(results, base_network, aws=False)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    # Build subnet array
    subnets = []
    for res in results:
        subnets.append({
            "name": res['department'].replace(" ", "-"),
            "properties": {
                "addressPrefix": f"{res['network_id']}{res['prefix']}"
            }
        })

    import json

    template = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "location": {
                "type": "string",
                "defaultValue": location,
                "metadata": {
                    "description": "Location for all resources"
                }
            },
            "vnetName": {
                "type": "string",
                "defaultValue": "SubnetMaster-VNet",
                "metadata": {
                    "description": "Virtual Network name"
                }
            },
            "vnetAddressSpace": {
                "type": "string",
                "defaultValue": base_network,
                "metadata": {
                    "description": "Virtual Network address space"
                }
            }
        },
        "resources": [
            {
                "type": "Microsoft.Network/virtualNetworks",
                "apiVersion": "2023-04-01",
                "name": "[parameters('vnetName')]",
                "location": "[parameters('location')]",
                "properties": {
                    "addressSpace": {
                        "addressPrefixes": [
                            "[parameters('vnetAddressSpace')]"
                        ]
                    },
                    "subnets": subnets
                },
                "tags": {
                    "project": "SubnetMasterAI",
                    "generated": now
                }
            }
        ],
        "outputs": {
            "vnetId": {
                "type": "string",
                "value": "[resourceId('Microsoft.Network/virtualNetworks', parameters('vnetName'))]"
            },
            "vnetName": {
                "type": "string",
                "value": "[parameters('vnetName')]"
            }
        }
    }

    return json.dumps(template, indent=2)


def generate_gcp_compute(results: list, base_network: str, region: str = "us-east1", project: str = "my-project") -> str:
    """
    Generate GCP gcloud commands for VPC and subnet creation.
    """
    results, base_network = _validated_cloud_plan(results, base_network, aws=False)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    lines = [
        "# ════════════════════════════════════════════════════════════════════",
        "# SubnetMaster AI — GCP Compute Engine Configuration",
        f"# Generated: {now}",
        "# Project: " + project,
        "# ════════════════════════════════════════════════════════════════════",
        "",
        f"# Set your project",
        f"gcloud config set project {project}",
        "",
        "# ════════════════════════════════════════════════════════════════════",
        "# Create Custom Mode VPC Network",
        "# ════════════════════════════════════════════════════════════════════",
        "",
        f"gcloud compute networks create subnetmaster-vpc \\",
        f"  --subnet-mode=custom \\",
        f"  --bgp-policy=legacy",
        "",
    ]

    # Subnets
    lines.append("# ════════════════════════════════════════════════════════════════════")
    lines.append("# Create Subnets")
    lines.append("# ════════════════════════════════════════════════════════════════════")
    lines.append("")

    for res in results:
        dep_safe = res['department'].replace(" ", "-").lower()

        lines.append(f"# {res['department']} Subnet")
        lines.append(f"gcloud compute networks subnets create {dep_safe} \\")
        lines.append(f"  --network=subnetmaster-vpc \\")
        lines.append(f"  --region={region} \\")
        lines.append(f"  --range={res['network_id']}{res['prefix']} \\")
        lines.append(f"  --description=\"Subnet for {res['department']} department\"")
        lines.append("")

    # Firewall rules
    lines.append("# ════════════════════════════════════════════════════════════════════")
    lines.append("# Firewall Rules - Allow internal traffic")
    lines.append("# ════════════════════════════════════════════════════════════════════")
    lines.append("")

    for res in results:
        dep_safe = res['department'].replace(" ", "-").lower()

        lines.append(f"# Allow traffic within {res['department']} subnet")
        lines.append(f"gcloud compute firewall-rules create allow-{dep_safe}-internal \\")
        lines.append(f"  --network=subnetmaster-vpc \\")
        lines.append(f"  --allow=all \\")
        lines.append(f"  --source-ranges={res['network_id']}{res['prefix']} \\")
        lines.append(f"  --description=\"Allow internal traffic for {res['department']}\"")
        lines.append("")

    lines.append("# ════════════════════════════════════════════════════════════════════")
    lines.append("# Done! Verify with:")
    lines.append("# ════════════════════════════════════════════════════════════════════")
    lines.append("")
    lines.append("# gcloud compute networks list")
    lines.append("# gcloud compute networks subnets list")

    return "\n".join(lines)


def generate_cloud_configs(results: list, base_network: str) -> dict:
    """
    Generate all cloud configs at once.
    Returns dict with all provider outputs.
    """
    return {
        "aws_terraform": generate_aws_terraform(results, base_network),
        "aws_cloudformation": generate_aws_cloudformation(results, base_network),
        "azure_arm": generate_azure_arm(results, base_network),
        "gcp_compute": generate_gcp_compute(results, base_network),
    }