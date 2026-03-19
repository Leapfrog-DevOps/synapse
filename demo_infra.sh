#!/usr/bin/env bash
# demo_infra.sh — Creates deliberately vulnerable AWS resources for risk-platform demo.
# All resources tagged demo=true for easy cleanup.
#
# Usage: ensure .env is loaded first:
#   export $(grep -v '^#' .env | xargs) && ./demo_infra.sh

set -e

PROFILE="${AWS_PROFILE:?Set AWS_PROFILE in .env}"
REGION="${AWS_DEFAULT_REGION:-us-east-1}"
ACCOUNT="${AWS_ACCOUNT_ID:?Set AWS_ACCOUNT_ID in .env}"
AZ="${REGION}a"
AWS="aws --profile $PROFILE --region $REGION"

echo "============================================================"
echo " Creating demo infrastructure in account $ACCOUNT"
echo "============================================================"

# ── 1. S3 BUCKETS ─────────────────────────────────────────────────────────────
echo ""
echo "[1/5] Creating S3 buckets..."

# Bucket 1: public-data — public ACLs, no encryption, no versioning (CRITICAL+HIGH)
$AWS s3api create-bucket --bucket demo-public-data-$ACCOUNT --region $REGION 2>&1 | grep -v "^$" || true
$AWS s3api put-bucket-ownership-controls --bucket demo-public-data-$ACCOUNT \
    --ownership-controls '{"Rules":[{"ObjectOwnership":"BucketOwnerPreferred"}]}'
$AWS s3api delete-public-access-block --bucket demo-public-data-$ACCOUNT
$AWS s3api put-bucket-acl --bucket demo-public-data-$ACCOUNT --acl public-read
$AWS s3api put-bucket-tagging --bucket demo-public-data-$ACCOUNT \
    --tagging 'TagSet=[{Key=demo,Value=true},{Key=env,Value=prod}]'
echo "  ✓ demo-public-data-$ACCOUNT (public-read, no encryption)"

# Bucket 2: prod-secrets — no versioning, no logging, no encryption (HIGH+MEDIUM)
$AWS s3api create-bucket --bucket demo-prod-secrets-$ACCOUNT --region $REGION 2>&1 | grep -v "^$" || true
$AWS s3api put-bucket-tagging --bucket demo-prod-secrets-$ACCOUNT \
    --tagging 'TagSet=[{Key=demo,Value=true},{Key=env,Value=prod},{Key=data,Value=pii}]'
echo "  ✓ demo-prod-secrets-$ACCOUNT (no versioning, no encryption, name=prod+secrets)"

# Bucket 3: clean-logs — versioning + encryption enabled (LOW/baseline for contrast)
$AWS s3api create-bucket --bucket demo-clean-logs-$ACCOUNT --region $REGION 2>&1 | grep -v "^$" || true
$AWS s3api put-bucket-versioning --bucket demo-clean-logs-$ACCOUNT \
    --versioning-configuration Status=Enabled
$AWS s3api put-bucket-encryption --bucket demo-clean-logs-$ACCOUNT \
    --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
$AWS s3api put-bucket-tagging --bucket demo-clean-logs-$ACCOUNT \
    --tagging 'TagSet=[{Key=demo,Value=true},{Key=env,Value=dev}]'
echo "  ✓ demo-clean-logs-$ACCOUNT (encrypted + versioned — baseline)"

# ── 2. IAM ROLE (overpowered, used by EC2) ────────────────────────────────────
echo ""
echo "[2/5] Creating IAM role with overpowered permissions..."

# Trust policy — EC2 can assume this role
cat > /tmp/demo-trust.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "ec2.amazonaws.com"},
    "Action": "sts:AssumeRole"
  }]
}
EOF

$AWS iam create-role \
    --role-name demo-overpowered-role \
    --assume-role-policy-document file:///tmp/demo-trust.json \
    --tags Key=demo,Value=true 2>&1 | grep -E "RoleName|Arn" || true

# Attach AdministratorAccess — maximises blast radius score
$AWS iam attach-role-policy \
    --role-name demo-overpowered-role \
    --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# Create instance profile so EC2 can use the role
$AWS iam create-instance-profile \
    --instance-profile-name demo-overpowered-profile 2>&1 | grep -E "InstanceProfileName|Arn" || true
$AWS iam add-role-to-instance-profile \
    --instance-profile-name demo-overpowered-profile \
    --role-name demo-overpowered-role

echo "  ✓ demo-overpowered-role (AdministratorAccess attached)"

# ── 3. IAM USER (no MFA, with access key) ─────────────────────────────────────
echo ""
echo "[3/5] Creating IAM user with access key and no MFA..."

$AWS iam create-user --user-name demo-nomfa-user --tags Key=demo,Value=true 2>&1 | grep "UserName" || true
$AWS iam attach-user-policy \
    --user-name demo-nomfa-user \
    --policy-arn arn:aws:iam::aws:policy/AmazonS3FullAccess
$AWS iam create-access-key --user-name demo-nomfa-user --query 'AccessKey.AccessKeyId' --output text || true
echo "  ✓ demo-nomfa-user (S3FullAccess, access key, no MFA)"

# ── 4. SECURITY GROUP (wide open) ─────────────────────────────────────────────
echo ""
echo "[4/5] Creating wide-open security group..."

VPC_ID=$($AWS ec2 describe-vpcs --filters Name=isDefault,Values=true \
    --query 'Vpcs[0].VpcId' --output text)
echo "  Using default VPC: $VPC_ID"

SG_ID=$($AWS ec2 create-security-group \
    --group-name demo-wide-open-sg \
    --description "Demo: deliberately insecure SG" \
    --vpc-id $VPC_ID \
    --tag-specifications "ResourceType=security-group,Tags=[{Key=demo,Value=true}]" \
    --query 'GroupId' --output text)

# Open SSH, RDP, MySQL, HTTP to the internet — triggers Critical Prowler checks
$AWS ec2 authorize-security-group-ingress --group-id $SG_ID \
    --ip-permissions \
    'IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0,Description=SSH-open}]' \
    'IpProtocol=tcp,FromPort=3389,ToPort=3389,IpRanges=[{CidrIp=0.0.0.0/0,Description=RDP-open}]' \
    'IpProtocol=tcp,FromPort=3306,ToPort=3306,IpRanges=[{CidrIp=0.0.0.0/0,Description=MySQL-open}]' \
    'IpProtocol=tcp,FromPort=80,ToPort=80,IpRanges=[{CidrIp=0.0.0.0/0,Description=HTTP-open}]'
echo "  ✓ $SG_ID (ports 22, 3389, 3306, 80 open to 0.0.0.0/0)"

# ── 5. EC2 INSTANCE ───────────────────────────────────────────────────────────
echo ""
echo "[5/5] Launching EC2 instance (public IP, open SG, IMDSv1, overpowered role)..."

# Wait for instance profile to propagate (IAM eventual consistency)
echo "  Waiting 10s for IAM instance profile to propagate..."
sleep 10

# Get latest Amazon Linux 2 AMI
AMI_ID=$($AWS ec2 describe-images \
    --owners amazon \
    --filters "Name=name,Values=amzn2-ami-hvm-2.0.*-x86_64-gp2" \
              "Name=state,Values=available" \
    --query 'sort_by(Images,&CreationDate)[-1].ImageId' \
    --output text)
echo "  Using AMI: $AMI_ID"

SUBNET_ID=$($AWS ec2 describe-subnets \
    --filters Name=availabilityZone,Values=$AZ Name=defaultForAz,Values=true \
    --query 'Subnets[0].SubnetId' --output text)

INSTANCE_ID=$($AWS ec2 run-instances \
    --image-id $AMI_ID \
    --instance-type t3.micro \
    --security-group-ids $SG_ID \
    --subnet-id $SUBNET_ID \
    --associate-public-ip-address \
    --iam-instance-profile Name=demo-overpowered-profile \
    --metadata-options "HttpTokens=optional,HttpEndpoint=enabled" \
    --tag-specifications \
        "ResourceType=instance,Tags=[{Key=Name,Value=demo-prod-api-server},{Key=demo,Value=true},{Key=env,Value=prod}]" \
    --query 'Instances[0].InstanceId' \
    --output text)

echo "  ✓ EC2 instance: $INSTANCE_ID"
echo "  Waiting for public IP assignment..."
sleep 8
PUBLIC_IP=$($AWS ec2 describe-instances --instance-ids $INSTANCE_ID \
    --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
echo "  ✓ Public IP: $PUBLIC_IP"

# ── SUMMARY ───────────────────────────────────────────────────────────────────
echo ""
echo "============================================================"
echo " DONE — resources created in account $ACCOUNT"
echo "============================================================"
echo ""
echo "  S3 (vulnerable):   demo-public-data-$ACCOUNT"
echo "  S3 (vulnerable):   demo-prod-secrets-$ACCOUNT"
echo "  S3 (clean):        demo-clean-logs-$ACCOUNT"
echo "  IAM Role:          demo-overpowered-role (AdministratorAccess)"
echo "  IAM User:          demo-nomfa-user (no MFA)"
echo "  Security Group:    $SG_ID (22,3389,3306,80 open)"
echo "  EC2:               $INSTANCE_ID  IP=$PUBLIC_IP"
echo ""
echo "  Expected Prowler findings: ~15-25 FAILs"
echo "  Expected risk scores: EC2 ~70-85, prod-secrets ~15, public-data ~20, clean-logs ~5"
echo ""
echo "  To clean up everything later:"
echo "  aws --profile $PROFILE --region $REGION ec2 terminate-instances --instance-ids $INSTANCE_ID"
echo "  aws --profile $PROFILE --region $REGION ec2 delete-security-group --group-id $SG_ID"
echo "  aws --profile $PROFILE --region $REGION s3 rb s3://demo-public-data-$ACCOUNT --force"
echo "  aws --profile $PROFILE --region $REGION s3 rb s3://demo-prod-secrets-$ACCOUNT --force"
echo "  aws --profile $PROFILE --region $REGION s3 rb s3://demo-clean-logs-$ACCOUNT --force"
echo "  aws --profile $PROFILE iam remove-role-from-instance-profile --instance-profile-name demo-overpowered-profile --role-name demo-overpowered-role"
echo "  aws --profile $PROFILE iam delete-instance-profile --instance-profile-name demo-overpowered-profile"
echo "  aws --profile $PROFILE iam detach-role-policy --role-name demo-overpowered-role --policy-arn arn:aws:iam::aws:policy/AdministratorAccess"
echo "  aws --profile $PROFILE iam delete-role --role-name demo-overpowered-role"
echo "  aws --profile $PROFILE iam delete-user --user-name demo-nomfa-user"
