# PTR Record Automation for EC2 + Active Directory DNS

Automatically creates and maintains PTR (reverse DNS) records in Active Directory-integrated DNS zones whenever an EC2 instance is launched. The Lambda function is triggered by EventBridge, authenticates to HashiCorp Vault to retrieve AD service-account credentials, then writes the PTR record directly into AD DNS via LDAP or RFC 2136 dynamic update.

---

## Table of Contents

1. [Architecture](#architecture)
2. [How It Works](#how-it-works)
3. [Repository Structure](#repository-structure)
4. [Prerequisites](#prerequisites)
5. [AD Server Setup](#ad-server-setup)
6. [Vault Setup](#vault-setup)
7. [AWS Infrastructure Setup](#aws-infrastructure-setup)
8. [Lambda Deployment](#lambda-deployment)
9. [Environment Variables Reference](#environment-variables-reference)
10. [Spoke Registrations (Multi-Account)](#spoke-registrations-multi-account)
11. [DNS Update Methods](#dns-update-methods)
12. [Vault Authentication Methods](#vault-authentication-methods)
13. [TSIG Configuration (RFC 2136)](#tsig-configuration-rfc-2136)
14. [AD LDAP Connection Details](#ad-ldap-connection-details)
15. [AD DNS Partition Configuration](#ad-dns-partition-configuration)
16. [Instance Filtering (Tag-Based)](#instance-filtering-tag-based)
17. [Reverse Zone Discovery](#reverse-zone-discovery)
18. [Known Challenges and Solutions](#known-challenges-and-solutions)
19. [Troubleshooting](#troubleshooting)
20. [Cleanup](#cleanup)

---

## Architecture

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────────┐
│   EC2 Launch    │────▶│  CloudTrail +   │────▶│  Lambda Function    │
│  (RunInstances) │     │  EventBridge    │     │  PTR-Automation     │
└─────────────────┘     └─────────────────┘     └──────────┬──────────┘
                                                            │
                   ┌────────────────────────────────────────┼─────────────────────────────────────┐
                   │                                        │                                     │
                   ▼                                        ▼                                     ▼
         ┌─────────────────┐                    ┌─────────────────────┐              ┌────────────────────┐
         │  HashiCorp      │                    │  AD DNS Server      │              │  AWS EC2 API       │
         │  Vault          │                    │  LDAPS port 636     │              │  DescribeInstances │
         │  (Credentials)  │                    │  or DNS port 53     │              │  (via VPC endpoint)│
         └─────────────────┘                    └─────────────────────┘              └────────────────────┘
```

**Network path:** Lambda runs inside private VPC subnets. It reaches AWS APIs (STS, EC2) through Interface VPC Endpoints (no NAT required). It reaches Vault and the AD server over the VPC's private network.

---

## How It Works

1. **EC2 Instance Launch** — a user or automation calls `RunInstances`. CloudTrail captures the API call.
2. **EventBridge rule fires** — the rule `PTR-EC2-Launch-Rule` matches `RunInstances` events and invokes the Lambda.
3. **Lambda validates the event**:
   - Skips any event that is not `RunInstances`.
   - Skips failed launches (events with an `errorCode`).
   - Skips events with no instance IDs in `responseElements`.
4. **Instance readiness polling** — Lambda calls `DescribeInstances` up to `LOOKUP_ATTEMPTS` times (default: 6) with `LOOKUP_DELAY_SECONDS` (default: 5 s) between attempts, waiting until both `PrivateIpAddress` and `PrivateDnsName` are populated.
5. **Tag check** — the instance must have the configured tag (default: `AutoPTR` with any value, or a specific value if `DEFAULT_REQUIRED_TAG_VALUE` is set). Untagged instances are skipped with status `skipped-tag`.
6. **VPC check** — if the spoke registration includes a `VpcId`, instances in other VPCs in that account are skipped with status `skipped-vpc`.
7. **Reverse zone resolution** — either taken directly from the spoke registration's `ReverseHostedZoneName` or auto-discovered by querying SOA records for `/24`, `/16`, and `/8` candidates against the configured DNS servers.
8. **Duplicate check** — Lambda queries each DNS server. If the PTR record already points to the correct hostname, it returns `already-present` without writing.
9. **Record write** — Lambda writes (or updates) the PTR record via the configured method (`ldap` or `rfc2136`) against each server in sequence until one succeeds.
10. **Response** — Lambda returns the instance ID, private IP, record name, PTR value, DNS server used, zone name, and final status for each instance processed in the event.

---

## Repository Structure

```
.
├── index.py                   # Lambda handler (all logic in one file)
├── requirements.txt           # Python package pins (dnspython, ldap3)
├── package/                   # Pre-installed Lambda dependencies
│   ├── dns/                   # dnspython 2.6.1
│   ├── ldap3/                 # ldap3 2.9.1
│   └── pyasn1/                # transitive dep of ldap3
├── setup-ptr-automation.sh    # One-shot AWS infrastructure setup script
└── cleanup-ptr-automation.sh  # Teardown script
```

> **Note:** `lambda.zip` and `*.pem` files are excluded from version control via `.gitignore`. Build the zip locally before deploying (see [Lambda Deployment](#lambda-deployment)).

---

## Prerequisites

| Requirement | Notes |
|-------------|-------|
| Python 3.11 | Lambda runtime |
| AWS CLI | Configured with credentials that can manage Lambda, IAM, EventBridge, EC2 |
| HashiCorp Vault | Accessible from the Lambda VPC |
| Active Directory | With an AD-integrated reverse DNS zone |
| CloudTrail | Enabled in the account; EventBridge uses CloudTrail events |

Python dependencies (pinned in `requirements.txt`):

```
dnspython==2.6.1
ldap3==2.9.1
```

---

## AD Server Setup

Run the following on the AD/DNS server (PowerShell as Administrator).

### Step 1 — Install AD DS and DNS

```powershell
# Set DNS to localhost
$adapter = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
Set-DnsClientServerAddress -InterfaceAlias $adapter.Name -ServerAddresses 127.0.0.1

# Install roles
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools

# Promote to domain controller and install DNS
$dsrmPassword = ConvertTo-SecureString "StrongPassword@123" -AsPlainText -Force
Install-ADDSForest `
  -DomainName "corp.local" `
  -DomainNetBIOSName "CORP" `
  -ForestMode "7" `
  -DomainMode "7" `
  -InstallDNS `
  -SafeModeAdministratorPassword $dsrmPassword `
  -Force
```

### Step 2 — Create the Reverse Lookup Zone

```powershell
# Create reverse zone for 10.0.0.0/16
Add-DnsServerPrimaryZone -NetworkId "10.0.0.0/16" -ReplicationScope "Forest"

# Verify
Get-DnsServerZone | Where-Object { $_.ZoneName -like "*in-addr*" }
```

### Step 3 — Create the AD Service Account

```powershell
New-ADUser `
  -Name "svc-dns-updater" `
  -UserPrincipalName "svc-dns-updater@corp.local" `
  -Path "CN=Users,DC=corp,DC=local" `
  -AccountPassword (ConvertTo-SecureString "YourSecurePassword123!" -AsPlainText -Force) `
  -Enabled $true `
  -PasswordNeverExpires $true
```

### Step 4 — Grant DNS Write Permissions

```powershell
$zone = "DC=0.10.in-addr.arpa,CN=MicrosoftDNS,DC=ForestDnsZones,DC=corp,DC=local"
$user = "CORP\svc-dns-updater"

$acl = Get-Acl "AD:\$zone"
$identity = New-Object System.Security.Principal.NTAccount($user)
$rights = [System.DirectoryServices.ActiveDirectoryRights]"CreateChild,DeleteChild,Self,WriteProperty,GenericRead"
$type   = [System.Security.AccessControl.AccessControlType]::Allow
$inherit = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All

$rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($identity, $rights, $type, $inherit)
$acl.AddAccessRule($rule)
Set-Acl "AD:\$zone" $acl

# Verify
(Get-Acl "AD:\$zone").Access | Where-Object { $_.IdentityReference -like "*svc-dns-updater*" }
```

### Step 5 — Configure LDAPS (TLS on port 636)

```powershell
# Create a self-signed certificate (valid 5 years)
$cert = New-SelfSignedCertificate `
  -DnsName "$(hostname).corp.local", "corp.local" `
  -CertStoreLocation "Cert:\LocalMachine\My" `
  -KeySpec KeyExchange `
  -NotAfter (Get-Date).AddYears(5)

# Add to trusted root store so local clients trust it
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
$store.Open("ReadWrite")
$store.Add($cert)
$store.Close()

# Export as PEM so Lambda can use it
$base64 = [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks')
$pem = "-----BEGIN CERTIFICATE-----`n$base64`n-----END CERTIFICATE-----"
[System.IO.File]::WriteAllText("C:\ldaps-cert.pem", $pem)

# Restart AD DS to activate LDAPS
Restart-Service NTDS -Force

# Verify LDAPS is listening
Test-NetConnection -ComputerName localhost -Port 636
```

Copy the exported `ldaps-cert.pem` to the project root. It will be bundled into the Lambda ZIP and referenced by `AD_LDAP_CACERT=/var/task/ldaps-cert.pem`.

---

## Vault Setup

Run these commands from a host that can reach the Vault server, after Vault is initialized and unsealed.

```bash
export VAULT_ADDR='http://<VAULT_IP>:8200'
vault login <ROOT_TOKEN>

# Enable KV v2 secrets engine
vault secrets enable -path=secret kv-v2

# Store the AD service account credentials
vault kv put secret/dns/ad-credentials \
  username="CORP\\svc-dns-updater" \
  password="YourSecurePassword123!"

# Enable AWS IAM auth
vault auth enable aws

# Create a policy that allows the Lambda to read the secret
vault policy write ptr-policy - <<EOF
path "secret/data/dns/ad-credentials" {
  capabilities = ["read"]
}
EOF

# Bind the Lambda's IAM role to the policy
# Replace ACCOUNT_ID and the role ARN to match your environment
vault write auth/aws/role/ptr-lambda-role \
  auth_type=iam \
  bound_iam_principal_arn=arn:aws:iam::<ACCOUNT_ID>:role/PTR-Lambda-Role \
  policies=ptr-policy \
  ttl=1h
```

### Verify

```bash
vault secrets list
vault kv get secret/dns/ad-credentials
vault auth list
vault policy read ptr-policy
vault read auth/aws/role/ptr-lambda-role
```

---

## AWS Infrastructure Setup

The `setup-ptr-automation.sh` script automates the following steps. Review and update the variables at the top of the script before running:

| Variable | Description |
|----------|-------------|
| `REGION` | AWS region |
| `VPC_ID` | VPC where Lambda runs |
| `AD_SERVER_IP` | Private IP of the AD/DNS server |
| `ACCOUNT_ID` | AWS account ID |
| `KEY_PAIR` | EC2 key pair name (for Vault server SSH) |
| `LAMBDA_NAME` | Lambda function name |
| `LAMBDA_ROLE` | Lambda IAM role name |
| `PUBLIC_SUBNET` | Subnet for the Vault server (needs public IP) |
| `PRIVATE_SUBNET_1/2` | Private subnets for Lambda |

What the script creates:

1. **Lambda security group** (`ptr-lambda-sg`) — egress: AD port 636 (LDAPS), AD port 53 (DNS), Vault port 8200, AWS APIs port 443.
2. **Vault security group** (`vault-server-sg`) — ingress from Lambda on 8200; SSH 22 from anywhere.
3. **AD security group rules** — ingress on 53 (TCP/UDP) and 636 from the Lambda SG.
4. **VPC DNS settings** — enables `enableDnsSupport` and `enableDnsHostnames` on the VPC.
5. **VPC Interface Endpoints** — STS and EC2 endpoints in the private subnets, so Lambda reaches AWS APIs without a NAT gateway.
6. **Vault IAM role** (`vault-server-role`) — allows the Vault EC2 instance to call `sts:GetCallerIdentity`, `iam:GetRole`, and `iam:GetInstanceProfile` (needed for AWS IAM auth).
7. **Vault EC2 instance** — Ubuntu 22.04, automatically installs Vault, initialises it, configures KV v2, AWS auth, and the `ptr-policy`. Init keys and root token are saved to `/root/vault-info.txt` on the instance (mode 600).
8. **Lambda IAM role permissions** — attaches `AWSLambdaVPCAccessExecutionRole` and adds `ec2:DescribeInstances`.
9. **Lambda VPC + env config** — updates the function's VPC subnets, security group, and all environment variables.
10. **EventBridge target** — adds the Lambda as a target to the `PTR-EC2-Launch-Rule` rule and grants EventBridge permission to invoke it.

```bash
chmod +x setup-ptr-automation.sh
./setup-ptr-automation.sh
```

After the script completes, SSH to the Vault server to retrieve its credentials:

```bash
ssh -i <KEY_PAIR>.pem ubuntu@<VAULT_PUBLIC_IP>
sudo cat /root/vault-info.txt
```

---

## Lambda Deployment

### 1. Install dependencies into the `package/` directory

```bash
pip install -r requirements.txt -t package/
```

### 2. Bundle into a ZIP

```bash
# Copy the cert into the root alongside index.py
cp /path/to/ldaps-cert.pem .

zip -r lambda.zip index.py ldaps-cert.pem
cd package && zip -r ../lambda.zip . && cd ..
```

> `ldaps-cert.pem` is placed at `/var/task/ldaps-cert.pem` inside Lambda. Set `AD_LDAP_CACERT=/var/task/ldaps-cert.pem` in the function's environment. It is excluded from git — never commit real certificates.

### 3. Create or update the Lambda function

```bash
# Create (first time)
aws lambda create-function \
  --function-name PTR-Record-Automation \
  --runtime python3.11 \
  --role arn:aws:iam::<ACCOUNT_ID>:role/PTR-Lambda-Role \
  --handler index.handler \
  --zip-file fileb://lambda.zip \
  --timeout 60 \
  --memory-size 128 \
  --region us-east-1

# Update code (subsequent deploys)
aws lambda update-function-code \
  --function-name PTR-Record-Automation \
  --zip-file fileb://lambda.zip \
  --region us-east-1
```

---

## Environment Variables Reference

All variables are read by `index.py`. Required variables raise a `RuntimeError` at runtime if missing; optional ones fall back to the documented default.

### Core

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `LOG_LEVEL` | No | `INFO` | Python log level: `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `PTR_RECORD_TTL` | **Yes** | — | TTL in seconds for created PTR records (e.g. `300`) |
| `DEFAULT_REQUIRED_TAG_KEY` | **Yes** | — | EC2 tag key that must be present (e.g. `AutoPTR`) |
| `DEFAULT_REQUIRED_TAG_VALUE` | No | `""` (any value) | If set, the tag value must also match exactly |
| `DEFAULT_SPOKE_ROLE_PATH` | No | `/troweprice/dns-mgmt/` | IAM role path used when assuming spoke roles (informational; the current code uses Lambda's own credentials) |
| `SPOKE_REGISTRATIONS_JSON` | No | `[]` | JSON array of per-account spoke registrations (see [Spoke Registrations](#spoke-registrations-multi-account)) |

### Instance Polling

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `LOOKUP_ATTEMPTS` | No | `6` | Max `DescribeInstances` attempts while waiting for a private IP |
| `LOOKUP_DELAY_SECONDS` | No | `5` | Seconds to sleep between polling attempts |

### DNS Lookup

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AD_DNS_SERVERS` | Conditionally | — | Comma-separated list of AD DNS server IPs used for PTR lookups and RFC 2136 updates. Required unless every spoke registration provides `DnsServers` |
| `AD_DNS_PORT` | No | `53` | DNS server port |
| `AD_DNS_TIMEOUT_SECONDS` | No | `10` | DNS query timeout in seconds (float) |
| `AD_DNS_USE_TCP` | No | `true` | Use TCP (not UDP) for DNS queries and RFC 2136 updates |

### DNS Update Method

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AD_DNS_UPDATE_METHOD` | No | `ldap` | `ldap` — write via LDAPS directly to AD; `rfc2136` — use DNS dynamic update (RFC 2136, optionally with TSIG) |

### LDAP Connection

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AD_LDAP_SERVERS` | No | falls back to `AD_DNS_SERVERS` | Comma-separated list of AD server IPs to use for LDAP writes (useful when LDAP servers differ from DNS servers) |
| `AD_LDAP_PORT` | No | `636` (SSL on), `389` (SSL off) | LDAP server port |
| `AD_LDAP_USE_SSL` | No | `true` | Connect via LDAPS (TLS). Set to `false` for plain LDAP on port 389 |
| `AD_LDAP_SKIP_VERIFY` | No | `false` | Skip TLS certificate verification. **Not recommended for production** |
| `AD_LDAP_CACERT` | No | — | Path to a PEM CA certificate file for LDAP TLS verification. Falls back to `REQUESTS_CA_BUNDLE` if unset |
| `AD_LDAP_TIMEOUT_SECONDS` | No | value of `AD_DNS_TIMEOUT_SECONDS` | LDAP connect and receive timeout in seconds |
| `AD_AUTH_METHOD` | No | auto-detected | Force LDAP bind method: `simple` or `ntlm`. Auto-detection uses NTLM when the username contains a backslash (`DOMAIN\user`), otherwise SIMPLE |

### AD DNS Partition

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AD_DNS_PARTITION` | No | `domain` | Which AD partition stores the DNS zones: `domain` → `DomainDnsZones`, `forest` → `ForestDnsZones`, `legacy` → `CN=System` |
| `AD_DNS_PARTITION_DN` | No | — | Full explicit DN of the `CN=MicrosoftDNS,...` container. Overrides `AD_DNS_PARTITION` entirely |

Computed partition DNs (when `AD_DNS_PARTITION_DN` is not set):

| `AD_DNS_PARTITION` | DN |
|--------------------|----|
| `domain` (default) | `CN=MicrosoftDNS,DC=DomainDnsZones,<defaultNamingContext>` |
| `forest` | `CN=MicrosoftDNS,DC=ForestDnsZones,<rootDomainNamingContext>` |
| `legacy` | `CN=MicrosoftDNS,CN=System,<defaultNamingContext>` |

### RFC 2136 TSIG (only used when `AD_DNS_UPDATE_METHOD=rfc2136`)

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AD_DNS_TSIG_KEY_NAME` | Conditionally | — | TSIG key name (FQDN). Required together with `AD_DNS_TSIG_SECRET` |
| `AD_DNS_TSIG_SECRET` | Conditionally | — | Base64-encoded TSIG secret. Required together with `AD_DNS_TSIG_KEY_NAME` |
| `AD_DNS_TSIG_ALGORITHM` | No | `hmac-sha256` | TSIG algorithm. Supported: `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha256-128`, `hmac-sha384`, `hmac-sha384-192`, `hmac-sha512`, `hmac-sha512-256` |

### HashiCorp Vault — Address and TLS

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VAULT_ADDR` | **Yes** | — | Vault server URL, e.g. `http://10.0.1.226:8200` |
| `VAULT_NAMESPACE` | No | — | Vault namespace (HCP Vault / Enterprise). Sent as `X-Vault-Namespace` header |
| `VAULT_CACERT` | No | — | Path to a PEM CA certificate for Vault TLS. Falls back to `REQUESTS_CA_BUNDLE` |
| `REQUESTS_CA_BUNDLE` | No | — | Alternate env var for CA bundle (used by both Vault and LDAP TLS) |
| `VAULT_SKIP_VERIFY` | No | `false` | Skip TLS certificate verification for Vault. **Not recommended for production** |
| `VAULT_TIMEOUT_SECONDS` | No | `10` | HTTP timeout for Vault API calls (float) |

### HashiCorp Vault — Authentication

`VAULT_AUTH_METHOD` controls which auth method is used. Auto-detection: if `VAULT_AUTH_METHOD` is not set, `aws-iam` is selected when both `TRP_VAULT_LOGIN_MOUNT` and `VAULT_ROLE` are present; otherwise `token`.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VAULT_AUTH_METHOD` | No | auto-detected | Auth method: `token`, `approle`, `jwt`, or `aws-iam` |
| `VAULT_AUTH_PATH` | No | method-specific | Override the Vault auth endpoint path |

**token auth** (`VAULT_AUTH_METHOD=token`):

| Variable | Required | Description |
|----------|----------|-------------|
| `VAULT_TOKEN` | **Yes** | Static Vault token |

**approle auth** (`VAULT_AUTH_METHOD=approle`):

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VAULT_ROLE_ID` | **Yes** | — | AppRole role ID |
| `VAULT_SECRET_ID` | **Yes** | — | AppRole secret ID |
| `VAULT_AUTH_PATH` | No | `auth/approle/troweprice/aws-iam/login` | AppRole login path |

**jwt auth** (`VAULT_AUTH_METHOD=jwt`):

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VAULT_JWT` or `UNITY_VAULT_TOKEN` | **Yes** | — | JWT token value |
| `VAULT_JWT_ROLE` | **Yes** | — | Vault role name for JWT auth |
| `VAULT_AUTH_PATH` | No | `auth/id-token/gitlab/custom/login` | JWT login path |

**aws-iam auth** (`VAULT_AUTH_METHOD=aws-iam`):

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TRP_VAULT_LOGIN_MOUNT` | **Yes** | — | Vault AWS auth mount name (e.g. `aws`) |
| `VAULT_ROLE` | **Yes** | — | Vault role name (e.g. `ptr-lambda-role`) |
| `TRP_VAULT_HOST` | **Yes** | — | Vault server hostname or IP; sent as `X-Vault-AWS-IAM-Server-ID` header to prevent replay attacks |
| `VAULT_AUTH_PATH` | No | `auth/<TRP_VAULT_LOGIN_MOUNT>/login` | Override login path |

### HashiCorp Vault — Secret Location

Two ways to specify the secret path:

**Option A — explicit path:**

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VAULT_SECRET_PATH` | **Yes (option A)** | — | Path within the mount (e.g. `dns/ad-credentials`) |
| `VAULT_SECRET_MOUNT` | No | `secret` | KV mount name |

**Option B — prefix + suffix:**

| Variable | Required | Description |
|----------|----------|-------------|
| `TRP_VAULT_SECRET_PREFIX` | **Yes (option B)** | Path prefix including mount, e.g. `secret/dns`. The first path segment is treated as the mount |
| `VAULT_SECRET_SUFFIX` | **Yes (option B)** | Path suffix, e.g. `ad-credentials`. Combined with the prefix to form the full path |

**Common secret options:**

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VAULT_SECRET_ENGINE_VERSION` | No | `2` | KV engine version: `1` or `2` |
| `VAULT_SECRET_USERNAME_KEY` | No | `username` | Key name in the secret that holds the AD username |
| `VAULT_SECRET_PASSWORD_KEY` | No | `password` | Key name in the secret that holds the AD password |

---

## Spoke Registrations (Multi-Account)

`SPOKE_REGISTRATIONS_JSON` is a JSON array that lets you customise behaviour per AWS account. If an account is not listed, the Lambda falls back to the global defaults (`DEFAULT_REQUIRED_TAG_KEY`, `AD_DNS_SERVERS`, etc.).

```json
[
  {
    "AccountId": "123456789012",
    "VpcId": "vpc-0abc1234",
    "ReverseHostedZoneName": "0.10.in-addr.arpa",
    "RequiredTagKey": "AutoPTR",
    "RequiredTagValue": "true",
    "Enabled": true,
    "DnsServers": ["10.0.1.106"]
  },
  {
    "AccountId": "987654321098",
    "VpcId": "vpc-0def5678",
    "ReverseHostedZoneName": "2.10.in-addr.arpa",
    "Enabled": false
  }
]
```

| Field | Required | Description |
|-------|----------|-------------|
| `AccountId` | **Yes** | AWS account ID (string) |
| `VpcId` | No | Only process instances in this VPC |
| `ReverseHostedZoneName` | No | Reverse zone name. If omitted, auto-discovered via SOA query |
| `RequiredTagKey` | No | Overrides `DEFAULT_REQUIRED_TAG_KEY` for this account |
| `RequiredTagValue` | No | Overrides `DEFAULT_REQUIRED_TAG_VALUE` for this account |
| `Enabled` | No | Set to `false` to disable all PTR automation for this account (Lambda returns an error) |
| `DnsServers` | No | Overrides `AD_DNS_SERVERS` for this account |

---

## DNS Update Methods

### `ldap` (default)

Writes the PTR record directly as an AD `dnsNode` LDAP object. This is the recommended method for AD-integrated DNS zones.

- Connects to AD via LDAPS (port 636, configurable).
- Reads the AD RootDSE to discover the default and root naming contexts.
- Constructs the zone DN based on the configured partition (`domain`, `forest`, or `legacy`).
- Checks if the `dnsNode` object already exists:
  - **Exists** → `MODIFY_REPLACE` the `dnsRecord` attribute and clear `dNSTombstoned`.
  - **Not exists** → `add` a new `dnsNode` object with `objectClass: [top, dnsNode]`.
- The `dnsRecord` binary blob is built using the proprietary AD DNS_COUNT_NAME format (see [Known Challenges](#known-challenges-and-solutions)).
- The record serial is derived from the zone's current SOA serial + 1.
- TimeStamp is set to `0` to create a static record (dynamic records age out).

### `rfc2136`

Sends a standard DNS dynamic update (RFC 2136) to the DNS server over TCP or UDP.

- Optionally signed with TSIG (see [TSIG Configuration](#tsig-configuration-rfc-2136)).
- Uses the same `AD_DNS_SERVERS` list for updates.
- Suitable for non-AD DNS servers that support dynamic update.

---

## Vault Authentication Methods

### `token`

Simplest method. Set `VAULT_TOKEN` to a long-lived or periodically rotated token.

### `approle`

Service-account style. Provide `VAULT_ROLE_ID` and `VAULT_SECRET_ID`. The Lambda exchanges them for a short-lived client token.

### `jwt`

JWT-based. Provide `VAULT_JWT` (or `UNITY_VAULT_TOKEN`) and `VAULT_JWT_ROLE`. Used with GitLab CI or other OIDC providers.

### `aws-iam` (recommended for Lambda)

The Lambda signs a `sts:GetCallerIdentity` request using its execution role credentials (SigV4) and sends it to Vault as proof of identity. No long-lived secrets needed.

Required variables: `TRP_VAULT_LOGIN_MOUNT`, `VAULT_ROLE`, `TRP_VAULT_HOST`.

The `TRP_VAULT_HOST` value is sent as the `X-Vault-AWS-IAM-Server-ID` header — Vault uses this to prevent replay attacks from one Vault cluster being used to authenticate against another.

---

## TSIG Configuration (RFC 2136)

TSIG authenticates DNS dynamic updates. Both `AD_DNS_TSIG_KEY_NAME` and `AD_DNS_TSIG_SECRET` must be set together (setting only one raises a `RuntimeError`).

```bash
# Generate a TSIG key (example using dnssec-keygen)
dnssec-keygen -a HMAC-SHA256 -b 256 -n HOST ptr-key

# Set env vars
AD_DNS_TSIG_KEY_NAME=ptr-key
AD_DNS_TSIG_SECRET=<base64-encoded-key-value>
AD_DNS_TSIG_ALGORITHM=hmac-sha256   # optional, this is the default
```

Supported algorithms: `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha256-128`, `hmac-sha384`, `hmac-sha384-192`, `hmac-sha512`, `hmac-sha512-256`.

---

## AD LDAP Connection Details

### Authentication auto-detection

The bind authentication method is chosen based on the username format:

- `DOMAIN\username` (backslash) → **NTLM**
- `username@domain` or plain `username` → **SIMPLE (LDAP simple bind)**
- Override with `AD_AUTH_METHOD=simple` or `AD_AUTH_METHOD=ntlm`

### TLS / LDAPS

By default (`AD_LDAP_USE_SSL=true`), connections use LDAPS on port 636. If `AD_LDAP_CACERT` (or `REQUESTS_CA_BUNDLE`) points to a PEM CA file, that CA is used for certificate verification. If `AD_LDAP_SKIP_VERIFY=true`, TLS is used but the certificate is not verified (useful in dev/test only).

To disable TLS entirely (plain LDAP on port 389):

```
AD_LDAP_USE_SSL=false
AD_LDAP_PORT=389
```

### LDAP vs DNS servers

`AD_LDAP_SERVERS` lets you route LDAP writes to a different set of hosts than DNS queries. If unset, `AD_DNS_SERVERS` is used for both.

---

## AD DNS Partition Configuration

Active Directory stores DNS zones in one of three partitions. Use `AD_DNS_PARTITION` to select which one the Lambda should look in.

| `AD_DNS_PARTITION` | DN pattern | Replication scope |
|--------------------|-----------|-------------------|
| `domain` (default) | `CN=MicrosoftDNS,DC=DomainDnsZones,<domain NC>` | All DCs in the domain |
| `forest` | `CN=MicrosoftDNS,DC=ForestDnsZones,<root domain NC>` | All DCs in the forest |
| `legacy` | `CN=MicrosoftDNS,CN=System,<domain NC>` | Older / non-application-partition |

If none of those work for your AD topology, set `AD_DNS_PARTITION_DN` to the exact LDAP DN of the `CN=MicrosoftDNS,...` container.

---

## Instance Filtering (Tag-Based)

Only instances that carry the required tag are processed. Tag matching rules:

- `DEFAULT_REQUIRED_TAG_KEY` must be present on the instance.
- If `DEFAULT_REQUIRED_TAG_VALUE` is empty (`""`), any tag value is accepted.
- If `DEFAULT_REQUIRED_TAG_VALUE` is non-empty, the tag value must match exactly (case-sensitive).

Example: to process all instances tagged `AutoPTR=true` only:

```
DEFAULT_REQUIRED_TAG_KEY=AutoPTR
DEFAULT_REQUIRED_TAG_VALUE=true
```

To process all instances that have any `AutoPTR` tag regardless of value:

```
DEFAULT_REQUIRED_TAG_KEY=AutoPTR
DEFAULT_REQUIRED_TAG_VALUE=   # leave empty or omit
```

---

## Reverse Zone Discovery

If `ReverseHostedZoneName` is not set in a spoke registration, the Lambda auto-discovers the correct reverse zone by querying the configured DNS servers for SOA records.

Candidates are checked in order (most specific first):

| IP example | Candidates checked in order |
|------------|----------------------------|
| `10.0.1.50` | `1.0.10.in-addr.arpa.` → `0.10.in-addr.arpa.` → `10.in-addr.arpa.` |

The first candidate for which any configured DNS server returns a non-empty SOA is selected. If no server responds positively to any candidate, the Lambda raises a `RuntimeError` with details of every query attempted.

To avoid the discovery overhead (and potential for misidentification), always set `ReverseHostedZoneName` in the spoke registration or configure the zone name directly.

---

## Known Challenges and Solutions

### 1. AD DNS record binary format (DNS_COUNT_NAME)

**Problem:** Windows AD DNS stores PTR records in a proprietary binary format inside the `dnsRecord` LDAP attribute. The PTR target name must use `DNS_COUNT_NAME` encoding: a 1-byte total-wire-length prefix, a 1-byte label count, and then the standard RFC 1035 wire format (length-prefixed labels + null terminator).

**Symptom:** Record appears in LDAP (`Get-ADObject`) but is invisible to DNS queries (`Resolve-DnsName`, `nslookup`).

**Solution:** `encode_dns_count_name()` implements the correct encoding. The 24-byte record header has a specific field layout:

```
Offset  Size  Endian  Field
0       2     LE      DataLength
2       2     LE      Type (12 = PTR)
4       1     —       Version (5)
5       1     —       Rank (240 = RANK_ZONE)
6       2     LE      Flags (0)
8       4     LE      Serial (current SOA serial + 1)
12      4     BE      TtlSeconds
16      4     LE      Reserved (0)
20      4     LE      TimeStamp (0 = static record)
24+     n     —       DNS_COUNT_NAME encoded target
```

### 2. Static vs. dynamic record timestamps

**Problem:** Records with a non-zero timestamp in the `TimeStamp` field are treated as dynamically registered. AD ages and scavenges them automatically, and they may not appear in DNS query responses right away.

**Symptom:** Record created in LDAP, exists in `Get-ADObject`, but not returned by `Get-DnsServerResourceRecord`.

**Solution:** `TimeStamp` is set to `0` in `build_ad_dns_record()`, which marks the record as static.

### 3. LDAPS certificate verification in Lambda

**Problem:** Lambda running inside a VPC cannot verify self-signed certificates from the AD server because the certificate is not in the default OS trust store.

**Symptom:** SSL handshake failure / certificate verification errors in Lambda logs.

**Solution:** Export the AD server's certificate in PEM format, bundle it with the Lambda ZIP, and point `AD_LDAP_CACERT` at `/var/task/ldaps-cert.pem`.

### 4. AD DNS partition discovery

**Problem:** Depending on how the AD forest was provisioned, DNS zones may reside in `DomainDnsZones`, `ForestDnsZones`, or `CN=System`. A hard-coded partition DN breaks deployments against non-standard AD configurations.

**Symptom:** `Zone <name> was not found in Active Directory partition ...` even though the zone exists.

**Solution:** `AD_DNS_PARTITION` lets you select `domain`, `forest`, or `legacy`. The partition DN is computed from AD RootDSE attributes (`defaultNamingContext`, `rootDomainNamingContext`). For completely non-standard topologies, `AD_DNS_PARTITION_DN` accepts a full explicit DN.

### 5. Lambda connectivity to AWS APIs from inside a VPC

**Problem:** Lambda runs in private subnets with no default route to the internet, so calls to EC2 and STS fail.

**Solution:** Create Interface VPC Endpoints for `com.amazonaws.<region>.ec2` and `com.amazonaws.<region>.sts` in the same VPC. With `privateDnsEnabled=true`, the SDK resolves the public endpoints to private IPs automatically.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| `No AD DNS servers configured` | `AD_DNS_SERVERS` not set and no `DnsServers` in spoke registration | Set `AD_DNS_SERVERS` |
| `Zone <name> was not found in AD partition` | Wrong `AD_DNS_PARTITION` or zone in different partition | Try `forest`, `domain`, or `legacy`; or set `AD_DNS_PARTITION_DN` |
| `LDAP add/modify failed` | AD service account lacks write permission on the zone | Re-run the PowerShell ACL grant (Step 4 in AD setup) |
| Record in LDAP but not in DNS | Wrong binary format or timestamp | Confirm `AD_DNS_UPDATE_METHOD=ldap` and that the code is not modified |
| `Unable to reach EC2 DescribeInstances` | No VPC endpoint or NAT for EC2 | Add the EC2 Interface VPC endpoint |
| `VAULT_ADDR is required` | Vault env var missing | Set `VAULT_ADDR` |
| `No AWS credentials available for Vault AWS IAM auth` | Lambda execution role has no STS access | Add the STS VPC endpoint or a route to STS |
| `skipped-tag` in results | Instance missing the required tag | Tag the instance with `DEFAULT_REQUIRED_TAG_KEY` |
| `skipped-vpc` in results | Instance VPC doesn't match spoke registration `VpcId` | Update the spoke registration or remove `VpcId` restriction |
| SSL certificate errors (LDAP) | Self-signed cert not trusted | Bundle the cert PEM and set `AD_LDAP_CACERT` |
| `Unable to determine reverse zone` | No SOA found for any candidate zone | Create the reverse zone in AD or set `ReverseHostedZoneName` in spoke registration |

Set `LOG_LEVEL=DEBUG` to get detailed logs of every LDAP operation, zone lookup, and Vault interaction.

---

## Cleanup

```bash
chmod +x cleanup-ptr-automation.sh
./cleanup-ptr-automation.sh
```

The cleanup script removes:
- Vault EC2 instance and test instances (tagged `test-ptr*`)
- VPC Interface Endpoints (all except S3)
- Security groups: `ptr-lambda-sg*` and `vault-server-sg*`
- IAM: `vault-server-profile` instance profile, `vault-server-role` IAM role, and the inline `vault-sts-policy`

> Lambda function, EventBridge rule, CloudTrail, and the AD server itself are **not** removed by the cleanup script. Delete those manually if required.
