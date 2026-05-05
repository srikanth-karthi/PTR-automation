#!/bin/bash
set -e

# ============================================
# PTR Record Automation - Complete Setup Script
# ============================================

# Configuration
REGION="us-east-1"
VPC_ID="vpc-012e5c29b5837e734"
AD_SERVER_IP="10.0.1.106"
ACCOUNT_ID="853973692277"
KEY_PAIR="srikanth-key-pair"
LAMBDA_NAME="PTR-Record-Automation"
LAMBDA_ROLE="PTR-Lambda-Role"

# Subnets
PUBLIC_SUBNET="subnet-0f9596375abc45f9d"    # 10.0.1.0/24
PRIVATE_SUBNET_1="subnet-004376d4f8ae4a24b"  # 10.0.3.0/24
PRIVATE_SUBNET_2="subnet-04942f0e233eb395a"  # 10.0.4.0/24

echo "============================================"
echo "Step 1: Create Security Groups"
echo "============================================"

# Lambda Security Group
LAMBDA_SG=$(aws ec2 create-security-group \
  --group-name "ptr-lambda-sg-$(date +%s)" \
  --description "Security group for PTR Lambda" \
  --vpc-id "$VPC_ID" \
  --region "$REGION" \
  --query 'GroupId' \
  --output text 2>/dev/null || echo "")

if [ -z "$LAMBDA_SG" ]; then
  LAMBDA_SG=$(aws ec2 describe-security-groups \
    --filters "Name=group-name,Values=ptr-lambda-sg*" "Name=vpc-id,Values=$VPC_ID" \
    --query 'SecurityGroups[0].GroupId' \
    --output text \
    --region "$REGION")
fi
echo "Lambda SG: $LAMBDA_SG"

# Vault Security Group
VAULT_SG=$(aws ec2 create-security-group \
  --group-name "vault-server-sg-$(date +%s)" \
  --description "Security group for Vault server" \
  --vpc-id "$VPC_ID" \
  --region "$REGION" \
  --query 'GroupId' \
  --output text 2>/dev/null || echo "")

if [ -z "$VAULT_SG" ]; then
  VAULT_SG=$(aws ec2 describe-security-groups \
    --filters "Name=group-name,Values=vault-server-sg*" "Name=vpc-id,Values=$VPC_ID" \
    --query 'SecurityGroups[0].GroupId' \
    --output text \
    --region "$REGION")
fi
echo "Vault SG: $VAULT_SG"

echo "============================================"
echo "Step 2: Configure Security Group Rules"
echo "============================================"

# Lambda SG egress rules
aws ec2 authorize-security-group-egress --group-id "$LAMBDA_SG" --protocol tcp --port 636 --cidr "$AD_SERVER_IP/32" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-egress --group-id "$LAMBDA_SG" --protocol tcp --port 53 --cidr "$AD_SERVER_IP/32" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-egress --group-id "$LAMBDA_SG" --protocol udp --port 53 --cidr "$AD_SERVER_IP/32" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-egress --group-id "$LAMBDA_SG" --protocol tcp --port 443 --cidr "0.0.0.0/0" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-egress --group-id "$LAMBDA_SG" --protocol tcp --port 8200 --cidr "10.0.0.0/16" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-ingress --group-id "$LAMBDA_SG" --protocol tcp --port 443 --source-group "$LAMBDA_SG" --region "$REGION" 2>/dev/null || true

# Vault SG rules
aws ec2 authorize-security-group-ingress --group-id "$VAULT_SG" --protocol tcp --port 8200 --source-group "$LAMBDA_SG" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-ingress --group-id "$VAULT_SG" --protocol tcp --port 8200 --cidr "10.0.0.0/16" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-ingress --group-id "$VAULT_SG" --protocol tcp --port 22 --cidr "0.0.0.0/0" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-egress --group-id "$VAULT_SG" --protocol tcp --port 443 --cidr "0.0.0.0/0" --region "$REGION" 2>/dev/null || true

# AD Server SG rules (allow from Lambda)
AD_SG="sg-04822ad8a924af74b"
aws ec2 authorize-security-group-ingress --group-id "$AD_SG" --protocol tcp --port 53 --source-group "$LAMBDA_SG" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-ingress --group-id "$AD_SG" --protocol udp --port 53 --source-group "$LAMBDA_SG" --region "$REGION" 2>/dev/null || true
aws ec2 authorize-security-group-ingress --group-id "$AD_SG" --protocol tcp --port 636 --source-group "$LAMBDA_SG" --region "$REGION" 2>/dev/null || true

echo "Security group rules configured"

echo "============================================"
echo "Step 3: Enable VPC DNS Settings"
echo "============================================"

aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --enable-dns-support '{"Value":true}' --region "$REGION"
aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --enable-dns-hostnames '{"Value":true}' --region "$REGION"
echo "VPC DNS enabled"

echo "============================================"
echo "Step 4: Create VPC Endpoints"
echo "============================================"

# STS Endpoint
aws ec2 create-vpc-endpoint \
  --vpc-id "$VPC_ID" \
  --service-name "com.amazonaws.$REGION.sts" \
  --vpc-endpoint-type Interface \
  --subnet-ids "$PRIVATE_SUBNET_1" "$PRIVATE_SUBNET_2" \
  --security-group-ids "$LAMBDA_SG" \
  --private-dns-enabled \
  --region "$REGION" 2>/dev/null || echo "STS endpoint exists"

# EC2 Endpoint
aws ec2 create-vpc-endpoint \
  --vpc-id "$VPC_ID" \
  --service-name "com.amazonaws.$REGION.ec2" \
  --vpc-endpoint-type Interface \
  --subnet-ids "$PRIVATE_SUBNET_1" "$PRIVATE_SUBNET_2" \
  --security-group-ids "$LAMBDA_SG" \
  --private-dns-enabled \
  --region "$REGION" 2>/dev/null || echo "EC2 endpoint exists"

echo "VPC endpoints created"

echo "============================================"
echo "Step 5: Create Vault Server IAM Role"
echo "============================================"

aws iam create-role \
  --role-name vault-server-role \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"Service": "ec2.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }]
  }' 2>/dev/null || echo "Role exists"

aws iam put-role-policy \
  --role-name vault-server-role \
  --policy-name vault-sts-policy \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": ["sts:GetCallerIdentity", "iam:GetRole", "iam:GetInstanceProfile"],
      "Resource": "*"
    }]
  }'

aws iam create-instance-profile --instance-profile-name vault-server-profile 2>/dev/null || true
aws iam add-role-to-instance-profile --instance-profile-name vault-server-profile --role-name vault-server-role 2>/dev/null || true

echo "Vault IAM role created"

echo "============================================"
echo "Step 6: Launch Vault Server"
echo "============================================"

# Get Ubuntu AMI
UBUNTU_AMI=$(aws ec2 describe-images \
  --owners 099720109477 \
  --filters "Name=name,Values=ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*" "Name=state,Values=available" \
  --query "Images | sort_by(@, &CreationDate) | [-1].ImageId" \
  --output text \
  --region "$REGION")

echo "Using Ubuntu AMI: $UBUNTU_AMI"

# User data script for Vault
VAULT_USER_DATA=$(cat <<'USERDATA'
#!/bin/bash
set -e

# Install Vault
apt-get update
apt-get install -y gpg wget

wget -O- https://apt.releases.hashicorp.com/gpg | gpg --dearmor -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | tee /etc/apt/sources.list.d/hashicorp.list
apt-get update
apt-get install -y vault

# Get instance private IP
PRIVATE_IP=$(curl -s http://169.254.169.254/latest/meta-data/local-ipv4)

# Configure Vault
cat > /etc/vault.d/vault.hcl <<EOF
ui = true
disable_mlock = true

storage "file" {
  path = "/opt/vault/data"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1
}

api_addr = "http://${PRIVATE_IP}:8200"
EOF

# Create data directory
mkdir -p /opt/vault/data
chown -R vault:vault /opt/vault

# Start Vault
systemctl enable vault
systemctl start vault

# Wait for Vault to start
sleep 5

# Initialize Vault and save keys
export VAULT_ADDR='http://127.0.0.1:8200'
vault operator init -key-shares=1 -key-threshold=1 -format=json > /root/vault-init.json

# Extract keys
UNSEAL_KEY=$(cat /root/vault-init.json | jq -r '.unseal_keys_b64[0]')
ROOT_TOKEN=$(cat /root/vault-init.json | jq -r '.root_token')

# Unseal Vault
vault operator unseal "$UNSEAL_KEY"

# Login
vault login "$ROOT_TOKEN"

# Enable secrets engine
vault secrets enable -path=secret kv-v2

# Store AD credentials
vault kv put secret/dns/ad-credentials \
  username="CORP\\svc-dns-updater" \
  password="YourSecurePassword123!"

# Enable AWS auth
vault auth enable aws

# Create policy
vault policy write ptr-policy - <<POLICY
path "secret/data/dns/ad-credentials" {
  capabilities = ["read"]
}
POLICY

# Create AWS auth role for Lambda
vault write auth/aws/role/ptr-lambda-role \
  auth_type=iam \
  bound_iam_principal_arn=arn:aws:iam::853973692277:role/PTR-Lambda-Role \
  policies=ptr-policy \
  ttl=1h

# Save info for user
echo "========================================" >> /root/vault-info.txt
echo "Vault Setup Complete" >> /root/vault-info.txt
echo "========================================" >> /root/vault-info.txt
echo "Unseal Key: $UNSEAL_KEY" >> /root/vault-info.txt
echo "Root Token: $ROOT_TOKEN" >> /root/vault-info.txt
echo "Vault Address: http://${PRIVATE_IP}:8200" >> /root/vault-info.txt
echo "========================================" >> /root/vault-info.txt

chmod 600 /root/vault-init.json /root/vault-info.txt
USERDATA
)

# Wait for instance profile to be ready
sleep 10

# Launch Vault instance
VAULT_INSTANCE=$(aws ec2 run-instances \
  --image-id "$UBUNTU_AMI" \
  --instance-type t3.small \
  --key-name "$KEY_PAIR" \
  --security-group-ids "$VAULT_SG" \
  --subnet-id "$PUBLIC_SUBNET" \
  --associate-public-ip-address \
  --iam-instance-profile Name=vault-server-profile \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=vault-server}]' \
  --user-data "$VAULT_USER_DATA" \
  --region "$REGION" \
  --query 'Instances[0].InstanceId' \
  --output text)

echo "Vault Instance: $VAULT_INSTANCE"

# Wait for instance to be running
aws ec2 wait instance-running --instance-ids "$VAULT_INSTANCE" --region "$REGION"

# Get Vault IPs
VAULT_INFO=$(aws ec2 describe-instances \
  --instance-ids "$VAULT_INSTANCE" \
  --query 'Reservations[0].Instances[0].[PrivateIpAddress,PublicIpAddress]' \
  --output text \
  --region "$REGION")

VAULT_PRIVATE_IP=$(echo "$VAULT_INFO" | awk '{print $1}')
VAULT_PUBLIC_IP=$(echo "$VAULT_INFO" | awk '{print $2}')

echo "Vault Private IP: $VAULT_PRIVATE_IP"
echo "Vault Public IP: $VAULT_PUBLIC_IP"

echo "============================================"
echo "Step 7: Configure Lambda IAM Role"
echo "============================================"

# Add VPC permissions
aws iam attach-role-policy \
  --role-name "$LAMBDA_ROLE" \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole 2>/dev/null || true

# Add EC2 DescribeInstances permission
aws iam put-role-policy \
  --role-name "$LAMBDA_ROLE" \
  --policy-name ec2-describe-policy \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": ["ec2:DescribeInstances"],
      "Resource": "*"
    }]
  }'

echo "Lambda IAM role configured"

echo "============================================"
echo "Step 8: Wait for Vault to Initialize"
echo "============================================"

echo "Waiting 120 seconds for Vault to initialize..."
sleep 120

echo "============================================"
echo "Step 9: Update Lambda Configuration"
echo "============================================"

# Update Lambda VPC config and environment variables
aws lambda update-function-configuration \
  --function-name "$LAMBDA_NAME" \
  --vpc-config "SubnetIds=$PRIVATE_SUBNET_1,$PRIVATE_SUBNET_2,SecurityGroupIds=$LAMBDA_SG" \
  --environment "Variables={AD_DNS_UPDATE_METHOD=ldap,AD_LDAP_USE_SSL=true,AD_LDAP_PORT=636,AD_LDAP_SERVERS=$AD_SERVER_IP,AD_DNS_SERVERS=$AD_SERVER_IP,AD_LDAP_SKIP_VERIFY=true,AD_DNS_PARTITION=forest,PTR_RECORD_TTL=300,DEFAULT_REQUIRED_TAG_KEY=AutoPTR,LOG_LEVEL=DEBUG,VAULT_ADDR=http://$VAULT_PRIVATE_IP:8200,VAULT_AUTH_METHOD=aws-iam,TRP_VAULT_LOGIN_MOUNT=aws,VAULT_ROLE=ptr-lambda-role,TRP_VAULT_HOST=$VAULT_PRIVATE_IP,TRP_VAULT_SECRET_PREFIX=secret/dns,VAULT_SECRET_SUFFIX=ad-credentials}" \
  --region "$REGION" \
  --query 'LastModified' \
  --output text

echo "Lambda configuration updated"

echo "============================================"
echo "Step 10: Configure EventBridge"
echo "============================================"

# Add Lambda as target
aws events put-targets \
  --rule PTR-EC2-Launch-Rule \
  --targets "Id=ptr-lambda-target,Arn=arn:aws:lambda:$REGION:$ACCOUNT_ID:function:$LAMBDA_NAME" \
  --region "$REGION"

# Add Lambda permission
aws lambda add-permission \
  --function-name "$LAMBDA_NAME" \
  --statement-id "eventbridge-ptr-trigger-$(date +%s)" \
  --action lambda:InvokeFunction \
  --principal events.amazonaws.com \
  --source-arn "arn:aws:events:$REGION:$ACCOUNT_ID:rule/PTR-EC2-Launch-Rule" \
  --region "$REGION" 2>/dev/null || true

echo "EventBridge configured"

echo "============================================"
echo "SETUP COMPLETE!"
echo "============================================"
echo ""
echo "Vault Server:"
echo "  Instance ID: $VAULT_INSTANCE"
echo "  Private IP: $VAULT_PRIVATE_IP"
echo "  Public IP: $VAULT_PUBLIC_IP"
echo "  SSH: ssh -i $KEY_PAIR.pem ubuntu@$VAULT_PUBLIC_IP"
echo ""
echo "Lambda Security Group: $LAMBDA_SG"
echo "Vault Security Group: $VAULT_SG"
echo ""
echo "To get Vault credentials, SSH to Vault server and run:"
echo "  sudo cat /root/vault-info.txt"
echo ""
echo "To test, launch an EC2 with tag AutoPTR=true"
echo "============================================"
