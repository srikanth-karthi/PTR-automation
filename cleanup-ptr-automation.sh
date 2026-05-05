#!/bin/bash

# ============================================
# Cleanup PTR Automation Resources
# ============================================

REGION="us-east-1"
VPC_ID="vpc-012e5c29b5837e734"

echo "Cleaning up PTR Automation resources..."

# Terminate Vault instances
echo "Terminating Vault instances..."
VAULT_INSTANCES=$(aws ec2 describe-instances \
  --filters "Name=tag:Name,Values=vault-server" "Name=instance-state-name,Values=running,pending,stopped" \
  --query 'Reservations[*].Instances[*].InstanceId' \
  --output text \
  --region "$REGION")

if [ -n "$VAULT_INSTANCES" ]; then
  aws ec2 terminate-instances --instance-ids $VAULT_INSTANCES --region "$REGION"
  echo "Terminated: $VAULT_INSTANCES"
fi

# Terminate test instances
echo "Terminating test PTR instances..."
TEST_INSTANCES=$(aws ec2 describe-instances \
  --filters "Name=tag:Name,Values=test-ptr*" "Name=instance-state-name,Values=running,pending,stopped" \
  --query 'Reservations[*].Instances[*].InstanceId' \
  --output text \
  --region "$REGION")

if [ -n "$TEST_INSTANCES" ]; then
  aws ec2 terminate-instances --instance-ids $TEST_INSTANCES --region "$REGION"
  echo "Terminated: $TEST_INSTANCES"
fi

echo "Waiting for instances to terminate..."
sleep 30

# Delete VPC Endpoints
echo "Deleting VPC Endpoints..."
ENDPOINTS=$(aws ec2 describe-vpc-endpoints \
  --filters "Name=vpc-id,Values=$VPC_ID" \
  --query 'VpcEndpoints[?ServiceName!=`com.amazonaws.us-east-1.s3`].VpcEndpointId' \
  --output text \
  --region "$REGION")

for EP in $ENDPOINTS; do
  aws ec2 delete-vpc-endpoints --vpc-endpoint-ids "$EP" --region "$REGION" 2>/dev/null || true
  echo "Deleted endpoint: $EP"
done

# Delete Security Groups
echo "Deleting Security Groups..."
for SG_NAME in "ptr-lambda-sg" "vault-server-sg"; do
  SG_IDS=$(aws ec2 describe-security-groups \
    --filters "Name=group-name,Values=${SG_NAME}*" "Name=vpc-id,Values=$VPC_ID" \
    --query 'SecurityGroups[*].GroupId' \
    --output text \
    --region "$REGION")

  for SG_ID in $SG_IDS; do
    aws ec2 delete-security-group --group-id "$SG_ID" --region "$REGION" 2>/dev/null || echo "Could not delete $SG_ID (may have dependencies)"
  done
done

# Delete IAM resources
echo "Cleaning up IAM resources..."
aws iam remove-role-from-instance-profile --instance-profile-name vault-server-profile --role-name vault-server-role 2>/dev/null || true
aws iam delete-instance-profile --instance-profile-name vault-server-profile 2>/dev/null || true
aws iam delete-role-policy --role-name vault-server-role --policy-name vault-sts-policy 2>/dev/null || true
aws iam delete-role --role-name vault-server-role 2>/dev/null || true

echo "============================================"
echo "Cleanup complete!"
echo "============================================"
