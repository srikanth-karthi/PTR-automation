
import json
import logging
import os
import ssl
import struct
import time
import base64
import urllib.error
import urllib.request

import boto3
import botocore.auth
import botocore.awsrequest
import botocore.session
import dns.exception
import dns.query
import dns.rcode
import dns.resolver
import dns.tsig
import dns.tsigkeyring
import dns.update
from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError
from ldap3 import ALL, BASE, LEVEL, Connection, MODIFY_REPLACE, NTLM, Server, SIMPLE, SUBTREE
from ldap3.core.exceptions import LDAPException
from ldap3.utils.dn import escape_rdn

logger = logging.getLogger()
logger.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())

sts = boto3.client("sts")
registration_cache = None
vault_secret_cache = None

TSIG_ALGORITHMS = {
    "hmac-md5": dns.tsig.HMAC_MD5,
    "hmac-sha1": dns.tsig.HMAC_SHA1,
    "hmac-sha224": dns.tsig.HMAC_SHA224,
    "hmac-sha256": dns.tsig.HMAC_SHA256,
    "hmac-sha256-128": dns.tsig.HMAC_SHA256_128,
    "hmac-sha384": dns.tsig.HMAC_SHA384,
    "hmac-sha384-192": dns.tsig.HMAC_SHA384_192,
    "hmac-sha512": dns.tsig.HMAC_SHA512,
    "hmac-sha512-256": dns.tsig.HMAC_SHA512_256,
}


def normalize_fqdn(name):
    if not str(name).strip():
        raise ValueError("Expected a non-empty DNS name")
    return str(name).rstrip(".") + "."


def normalize_bool(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() not in {"false", "0", "no", "off", ""}


def parse_server_list(value):
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if value is None:
        return []
    return [item.strip() for item in str(value).split(",") if item.strip()]


def load_registrations():
    global registration_cache

    if registration_cache is not None:
        return registration_cache

    raw = os.environ.get("SPOKE_REGISTRATIONS_JSON", "[]")
    registrations = json.loads(raw)
    if not isinstance(registrations, list):
        raise RuntimeError("SPOKE_REGISTRATIONS_JSON must be a JSON array")

    registration_cache = {}
    for registration in registrations:
        account_id = str(registration["AccountId"])
        registration_cache[account_id] = {
            "AccountId": account_id,
            "VpcId": registration["VpcId"],
            "ReverseHostedZoneName": normalize_fqdn(registration["ReverseHostedZoneName"]),
            "RequiredTagKey": registration.get("RequiredTagKey", os.environ["DEFAULT_REQUIRED_TAG_KEY"]),
            "RequiredTagValue": str(
                registration.get(
                    "RequiredTagValue",
                    os.environ.get("DEFAULT_REQUIRED_TAG_VALUE", ""),
                )
            ),
            "Enabled": normalize_bool(registration.get("Enabled", True), default=True),
            "DnsServers": parse_server_list(registration.get("DnsServers")),
        }

    return registration_cache


def get_spoke_config(account_id):
    item = load_registrations().get(account_id)
    if item and not item.get("Enabled", True):
        raise RuntimeError(f"Spoke registration for account {account_id} is disabled")
    if item:
        return item

    return {
        "AccountId": account_id,
        "RequiredTagKey": os.environ["DEFAULT_REQUIRED_TAG_KEY"],
        "RequiredTagValue": os.environ.get("DEFAULT_REQUIRED_TAG_VALUE", ""),
        "DnsServers": [],
        "Enabled": True,
    }


def raise_connectivity_error(service_name, cause):
    raise RuntimeError(
        f"Unable to reach {service_name} from the PTR automation Lambda. "
        "Because this function runs inside VPC subnets, those subnets need outbound access to AWS APIs. "
        "Use a NAT gateway or equivalent egress path. Interface VPC endpoints can help for regional services such as STS and EC2."
    ) from cause

def spoke_role_path():
    role_path = os.environ.get("DEFAULT_SPOKE_ROLE_PATH", "/troweprice/dns-mgmt/").strip()
    if not role_path:
        return "/"
    if not role_path.startswith("/"):
        role_path = "/" + role_path
    if not role_path.endswith("/"):
        role_path = role_path + "/"
    return role_path


def assume_spoke_role(account_id, region_name):
    # For same-account, use Lambda's own credentials
    return boto3.client("ec2", region_name=region_name)


def reverse_record_name(private_ip):
    octets = private_ip.split(".")
    if len(octets) != 4:
        raise ValueError(f"Expected IPv4 address, received: {private_ip}")
    return ".".join(reversed(octets)) + ".in-addr.arpa."


def has_required_tag(tags, config):
    required_key = config.get("RequiredTagKey", os.environ["DEFAULT_REQUIRED_TAG_KEY"])
    required_value = config.get("RequiredTagValue", os.environ.get("DEFAULT_REQUIRED_TAG_VALUE", ""))
    tag_map = {tag.get("Key"): tag.get("Value", "") for tag in tags or [] if tag.get("Key")}

    if required_key not in tag_map:
        return False
    if required_value == "":
        return True
    return tag_map[required_key] == required_value


def wait_for_instance(ec2_client, instance_id):
    attempts = int(os.getenv("LOOKUP_ATTEMPTS", "6"))
    delay = int(os.getenv("LOOKUP_DELAY_SECONDS", "5"))
    last_instance = None

    for attempt in range(1, attempts + 1):
        try:
            response = ec2_client.describe_instances(InstanceIds=[instance_id])
        except (ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError) as exc:
            raise_connectivity_error("EC2 DescribeInstances", exc)

        reservations = response.get("Reservations", [])
        if reservations and reservations[0].get("Instances"):
            instance = reservations[0]["Instances"][0]
            last_instance = instance
            if instance.get("PrivateIpAddress") and instance.get("PrivateDnsName"):
                return instance

        logger.info("Instance %s not ready yet, attempt %s of %s", instance_id, attempt, attempts)
        time.sleep(delay)

    if last_instance and last_instance.get("PrivateIpAddress"):
        return last_instance

    raise RuntimeError(f"Unable to describe instance {instance_id} with a private IP after retries")


def dns_server_port():
    return int(os.getenv("AD_DNS_PORT", "53"))


def dns_timeout():
    return float(os.getenv("AD_DNS_TIMEOUT_SECONDS", "10"))


def use_tcp_for_dns():
    return normalize_bool(os.getenv("AD_DNS_USE_TCP", "true"), default=True)


def ad_update_method():
    return os.getenv("AD_DNS_UPDATE_METHOD", "ldap").strip().lower()


def get_dns_servers(config):
    servers = config.get("DnsServers") or parse_server_list(os.getenv("AD_DNS_SERVERS"))
    if not servers:
        raise RuntimeError(
            "No AD DNS servers configured. Set AD_DNS_SERVERS or provide DnsServers in the spoke registration."
        )
    return servers


def reverse_zone_candidates(private_ip):
    octets = private_ip.split(".")
    if len(octets) != 4:
        raise ValueError(f"Expected IPv4 address, received: {private_ip}")

    candidates = []
    for prefix_length in range(3, 0, -1):
        candidates.append(".".join(reversed(octets[:prefix_length])) + ".in-addr.arpa.")
    return candidates


def zone_exists(server, zone_name):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [server]
    resolver.port = dns_server_port()
    resolver.timeout = dns_timeout()
    resolver.lifetime = dns_timeout()

    try:
        answer = resolver.resolve(zone_name, "SOA", tcp=use_tcp_for_dns(), raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False

    return answer.rrset is not None


def discover_reverse_zone(private_ip, dns_servers):
    candidates = reverse_zone_candidates(private_ip)
    errors = []

    for zone_name in candidates:
        for server in dns_servers:
            try:
                if zone_exists(server, zone_name):
                    logger.info("Selected reverse zone %s for %s using DNS server %s", zone_name, private_ip, server)
                    return zone_name
            except (dns.exception.DNSException, OSError) as exc:
                logger.warning("Unable to query zone %s on DNS server %s: %s", zone_name, server, exc)
                errors.append(f"{server}: {exc}")

    if errors:
        raise RuntimeError(
            f"Unable to determine reverse zone for {private_ip}. Checked candidates {candidates}. Errors: {'; '.join(errors)}"
        )

    raise RuntimeError(
        f"Unable to determine reverse zone for {private_ip}. Checked candidates: {', '.join(candidates)}"
    )


def resolve_tsig_algorithm(name):
    algorithm_name = str(name or "hmac-sha256").strip().lower()
    if algorithm_name not in TSIG_ALGORITHMS:
        supported = ", ".join(sorted(TSIG_ALGORITHMS))
        raise RuntimeError(f"Unsupported AD_DNS_TSIG_ALGORITHM '{algorithm_name}'. Supported values: {supported}")
    return TSIG_ALGORITHMS[algorithm_name]


def build_tsig_config():
    secret = os.getenv("AD_DNS_TSIG_SECRET", "").strip()
    key_name = os.getenv("AD_DNS_TSIG_KEY_NAME", "").strip()

    if not secret and not key_name:
        return None, None, None
    if not secret or not key_name:
        raise RuntimeError("AD_DNS_TSIG_KEY_NAME and AD_DNS_TSIG_SECRET must be set together")

    normalized_key_name = normalize_fqdn(key_name)
    keyring = dns.tsigkeyring.from_text({normalized_key_name: secret})
    return keyring, normalized_key_name, resolve_tsig_algorithm(os.getenv("AD_DNS_TSIG_ALGORITHM", "hmac-sha256"))


def vault_timeout_seconds():
    return float(os.getenv("VAULT_TIMEOUT_SECONDS", "10"))


def vault_ssl_context():
    if normalize_bool(os.getenv("VAULT_SKIP_VERIFY", "false"), default=False):
        return ssl._create_unverified_context()

    ca_bundle = os.getenv("VAULT_CACERT") or os.getenv("REQUESTS_CA_BUNDLE")
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)

    return ssl.create_default_context()


def vault_request(method, api_path, payload=None, token=None):
    vault_addr = os.environ.get("VAULT_ADDR", "").rstrip("/")
    if not vault_addr:
        raise RuntimeError("VAULT_ADDR is required when Vault-backed AD credentials are enabled")

    url = f"{vault_addr}/v1/{api_path.lstrip('/')}"
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=body, method=method.upper())
    request.add_header("Content-Type", "application/json")

    namespace = os.getenv("VAULT_NAMESPACE", "").strip()
    if namespace:
        request.add_header("X-Vault-Namespace", namespace)
    if token:
        request.add_header("X-Vault-Token", token)

    try:
        with urllib.request.urlopen(request, context=vault_ssl_context(), timeout=vault_timeout_seconds()) as response:
            response_body = response.read().decode("utf-8")
            return json.loads(response_body) if response_body else {}
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Vault request to {api_path} failed with HTTP {exc.code}: {details}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Unable to reach Vault endpoint {url}: {exc}") from exc


def resolve_vault_auth_method():
    method = os.getenv("VAULT_AUTH_METHOD", "").strip().lower()
    if method:
        return method
    if os.getenv("TRP_VAULT_LOGIN_MOUNT", "").strip() and os.getenv("VAULT_ROLE", "").strip():
        return "aws-iam"
    return "token"


def vault_auth_token_static():
    token = os.getenv("VAULT_TOKEN", "").strip()
    if not token:
        raise RuntimeError("VAULT_TOKEN is required when VAULT_AUTH_METHOD=token")
    return token


def vault_auth_token_approle():
    auth_path = os.getenv("VAULT_AUTH_PATH", "auth/approle/troweprice/aws-iam/login")
    role_id = os.getenv("VAULT_ROLE_ID", "").strip()
    secret_id = os.getenv("VAULT_SECRET_ID", "").strip()
    if not role_id or not secret_id:
        raise RuntimeError("VAULT_ROLE_ID and VAULT_SECRET_ID are required when VAULT_AUTH_METHOD=approle")
    response = vault_request("POST", auth_path, payload={"role_id": role_id, "secret_id": secret_id})
    return response["auth"]["client_token"]


def vault_auth_token_jwt():
    auth_path = os.getenv("VAULT_AUTH_PATH", "auth/id-token/gitlab/custom/login")
    jwt_value = os.getenv("VAULT_JWT", "").strip() or os.getenv("UNITY_VAULT_TOKEN", "").strip()
    role = os.getenv("VAULT_JWT_ROLE", "").strip()
    if not jwt_value or not role:
        raise RuntimeError("VAULT_JWT or UNITY_VAULT_TOKEN and VAULT_JWT_ROLE are required when VAULT_AUTH_METHOD=jwt")
    response = vault_request("POST", auth_path, payload={"jwt": jwt_value, "role": role})
    return response["auth"]["client_token"]


def vault_auth_token():
    method = resolve_vault_auth_method()
    auth_handlers = {
        "token": vault_auth_token_static,
        "approle": vault_auth_token_approle,
        "jwt": vault_auth_token_jwt,
        "aws-iam": vault_auth_token_aws_iam,
    }

    if method not in auth_handlers:
        raise RuntimeError(f"Unsupported VAULT_AUTH_METHOD '{method}'")

    return auth_handlers[method]()


def build_vault_aws_iam_login_payload():
    vault_host = os.getenv("TRP_VAULT_HOST", "").strip()
    if not vault_host:
        raise RuntimeError("TRP_VAULT_HOST is required when VAULT_AUTH_METHOD=aws-iam")

    role = os.getenv("VAULT_ROLE", "").strip()
    if not role:
        raise RuntimeError("VAULT_ROLE is required when VAULT_AUTH_METHOD=aws-iam")

    session = botocore.session.get_session()
    credentials = session.get_credentials()
    if credentials is None:
        raise RuntimeError("No AWS credentials available for Vault AWS IAM authentication")
    frozen = credentials.get_frozen_credentials()

    request = botocore.awsrequest.AWSRequest(
        method="POST",
        url="https://sts.amazonaws.com/",
        data="Action=GetCallerIdentity&Version=2011-06-15",
        headers={
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
            "Host": "sts.amazonaws.com",
            "X-Vault-AWS-IAM-Server-ID": vault_host,
        },
    )
    botocore.auth.SigV4Auth(frozen, "sts", os.environ.get("AWS_REGION", "us-east-1")).add_auth(request)

    headers = dict(request.headers.items())
    body = request.body if isinstance(request.body, bytes) else request.body.encode("utf-8")
    return {
        "role": role,
        "iam_http_request_method": request.method,
        "iam_request_url": base64.b64encode(request.url.encode("utf-8")).decode("utf-8"),
        "iam_request_body": base64.b64encode(body).decode("utf-8"),
        "iam_request_headers": base64.b64encode(json.dumps(headers).encode("utf-8")).decode("utf-8"),
    }


def vault_auth_token_aws_iam():
    login_mount = os.getenv("TRP_VAULT_LOGIN_MOUNT", "").strip()
    if not login_mount:
        raise RuntimeError("TRP_VAULT_LOGIN_MOUNT is required when VAULT_AUTH_METHOD=aws-iam")
    auth_path = os.getenv("VAULT_AUTH_PATH", f"auth/{login_mount}/login")
    response = vault_request("POST", auth_path, payload=build_vault_aws_iam_login_payload())
    return response["auth"]["client_token"]


def resolve_vault_secret_location():
    explicit_path = os.getenv("VAULT_SECRET_PATH", "").strip()
    if explicit_path:
        mount = os.getenv("VAULT_SECRET_MOUNT", "secret")
        return mount, explicit_path

    prefix = os.getenv("TRP_VAULT_SECRET_PREFIX", "").strip().strip("/")
    suffix = os.getenv("VAULT_SECRET_SUFFIX", "").strip().strip("/")
    if not prefix:
        raise RuntimeError(
            "Set VAULT_SECRET_PATH or TRP_VAULT_SECRET_PREFIX so the Lambda can locate the AD service-account secret"
        )
    if not suffix:
        raise RuntimeError(
            "VAULT_SECRET_SUFFIX is required when using TRP_VAULT_SECRET_PREFIX so the full secret path can be constructed"
        )

    parts = prefix.split("/", 1)
    mount = parts[0]
    base_path = parts[1] if len(parts) > 1 else ""
    secret_path = "/".join(part for part in [base_path, suffix] if part)
    return mount, secret_path


def fetch_ad_credentials_from_vault():
    global vault_secret_cache

    if vault_secret_cache is not None:
        return vault_secret_cache

    secret_mount, secret_path = resolve_vault_secret_location()
    secret_version = os.getenv("VAULT_SECRET_ENGINE_VERSION", "2").strip()
    username_key = os.getenv("VAULT_SECRET_USERNAME_KEY", "username").strip()
    password_key = os.getenv("VAULT_SECRET_PASSWORD_KEY", "password").strip()

    token = vault_auth_token()
    if secret_version == "2":
        response = vault_request("GET", f"{secret_mount}/data/{secret_path}", token=token)
        secret_data = response.get("data", {}).get("data", {})
    elif secret_version == "1":
        response = vault_request("GET", f"{secret_mount}/{secret_path}", token=token)
        secret_data = response.get("data", {})
    else:
        raise RuntimeError("VAULT_SECRET_ENGINE_VERSION must be '1' or '2'")

    username = str(secret_data.get(username_key, "")).strip()
    password = str(secret_data.get(password_key, "")).strip()
    if not username or not password:
        raise RuntimeError(
            f"Vault secret {secret_mount}/{secret_path} does not contain non-empty keys {username_key} and {password_key}"
        )

    vault_secret_cache = {"username": username, "password": password}
    return vault_secret_cache


def normalize_ptr_value(instance):
    private_dns_name = instance.get("PrivateDnsName")
    if not private_dns_name:
        raise RuntimeError(
            f"Instance {instance['InstanceId']} does not have a PrivateDnsName. "
            "Enable DNS support/hostnames on the VPC or extend the Lambda to compute a custom PTR target."
        )
    return normalize_fqdn(private_dns_name)


def relative_record_name(record_name, zone_name):
    if not record_name.endswith(zone_name):
        raise RuntimeError(f"Computed record name {record_name} does not belong to reverse zone {zone_name}")
    return record_name[: -len(zone_name)].rstrip(".")


def ad_ldap_port():
    default_port = "636" if normalize_bool(os.getenv("AD_LDAP_USE_SSL", "true"), default=True) else "389"
    return int(os.getenv("AD_LDAP_PORT", default_port))


def ad_ldap_timeout():
    return int(float(os.getenv("AD_LDAP_TIMEOUT_SECONDS", os.getenv("AD_DNS_TIMEOUT_SECONDS", "10"))))


def ad_ldap_servers(config):
    explicit_servers = parse_server_list(os.getenv("AD_LDAP_SERVERS"))
    if explicit_servers:
        return explicit_servers
    return get_dns_servers(config)


def ad_ldap_server_kwargs():
    kwargs = {"get_info": ALL, "connect_timeout": ad_ldap_timeout()}
    if normalize_bool(os.getenv("AD_LDAP_USE_SSL", "true"), default=True):
        tls_ca = os.getenv("AD_LDAP_CACERT", "").strip() or os.getenv("REQUESTS_CA_BUNDLE", "").strip()
        if normalize_bool(os.getenv("AD_LDAP_SKIP_VERIFY", "false"), default=False):
            from ldap3 import Tls
            import ssl as ldap_ssl

            kwargs["tls"] = Tls(validate=ldap_ssl.CERT_NONE)
        elif tls_ca:
            from ldap3 import Tls

            kwargs["tls"] = Tls(ca_certs_file=tls_ca)
        kwargs["use_ssl"] = True
    return kwargs


def ad_bind_authentication(username):
    method = os.getenv("AD_AUTH_METHOD", "").strip().lower()
    if method == "simple":
        return SIMPLE
    if method == "ntlm":
        return NTLM
    if "\\" in username:
        return NTLM
    return SIMPLE


def open_ad_connection(server_name):
    credentials = fetch_ad_credentials_from_vault()
    server = Server(server_name, port=ad_ldap_port(), **ad_ldap_server_kwargs())
    connection = Connection(
        server,
        user=credentials["username"],
        password=credentials["password"],
        authentication=ad_bind_authentication(credentials["username"]),
        receive_timeout=ad_ldap_timeout(),
        auto_bind=True,
    )
    return connection


def root_dse_attributes(connection):
    if not connection.search("", "(objectClass=*)", search_scope=BASE, attributes=["*"]):
        raise RuntimeError("Unable to read RootDSE from Active Directory")
    entry = connection.entries[0]

    # Access attributes safely - ldap3 may return them differently
    default_nc = None
    root_nc = None

    # Try different ways to access the attributes
    if hasattr(entry, 'defaultNamingContext') and entry.defaultNamingContext.values:
        default_nc = str(entry.defaultNamingContext.values[0])
    elif 'defaultNamingContext' in entry.entry_attributes_as_dict:
        vals = entry.entry_attributes_as_dict['defaultNamingContext']
        default_nc = str(vals[0]) if vals else None

    if hasattr(entry, 'rootDomainNamingContext') and entry.rootDomainNamingContext.values:
        root_nc = str(entry.rootDomainNamingContext.values[0])
    elif 'rootDomainNamingContext' in entry.entry_attributes_as_dict:
        vals = entry.entry_attributes_as_dict['rootDomainNamingContext']
        root_nc = str(vals[0]) if vals else None

    if not default_nc:
        raise RuntimeError("Could not retrieve defaultNamingContext from RootDSE")

    return {
        "defaultNamingContext": default_nc,
        "rootDomainNamingContext": root_nc or default_nc,
    }


def dns_partition_dn(connection):
    explicit_dn = os.getenv("AD_DNS_PARTITION_DN", "").strip()
    if explicit_dn:
        return explicit_dn

    attrs = root_dse_attributes(connection)
    partition = os.getenv("AD_DNS_PARTITION", "domain").strip().lower()
    if partition == "domain":
        return f"CN=MicrosoftDNS,DC=DomainDnsZones,{attrs['defaultNamingContext']}"
    if partition == "forest":
        return f"CN=MicrosoftDNS,DC=ForestDnsZones,{attrs['rootDomainNamingContext']}"
    if partition == "legacy":
        return f"CN=MicrosoftDNS,CN=System,{attrs['defaultNamingContext']}"
    raise RuntimeError("AD_DNS_PARTITION must be one of domain, forest, or legacy")


def zone_dn(connection, zone_name):
    zone_label = zone_name.rstrip(".")
    return f"DC={escape_rdn(zone_label)},{dns_partition_dn(connection)}"


def node_dn(connection, zone_name, record_name):
    relative_name = relative_record_name(record_name, zone_name)
    return f"DC={escape_rdn(relative_name)},{zone_dn(connection, zone_name)}"


def encode_dns_name_wire(fqdn):
    """Encode FQDN as RFC 1035 wire format (length-prefixed labels + null terminator)."""
    wire = bytearray()
    for label in normalize_fqdn(fqdn).rstrip(".").split("."):
        encoded_label = label.encode("utf-8")
        if len(encoded_label) > 63:
            raise RuntimeError(f"DNS label '{label}' is longer than 63 bytes")
        wire.append(len(encoded_label))
        wire.extend(encoded_label)
    wire.append(0)
    return bytes(wire)


def encode_dns_count_name(fqdn):
    """Encode FQDN as AD DNS_COUNT_NAME format: length + label_count + wire_format."""
    wire_format = encode_dns_name_wire(fqdn)
    label_count = len(normalize_fqdn(fqdn).rstrip(".").split("."))
    return struct.pack("BB", len(wire_format), label_count) + wire_format


def get_zone_soa_serial(connection, zone_dn_str):
    """Get current SOA serial from the zone's @ record."""
    soa_dn = f"DC=@,{zone_dn_str}"
    if not connection.search(soa_dn, "(objectClass=dnsNode)", search_scope=BASE, attributes=["dnsRecord"]):
        return 0
    entry = connection.entries[0]
    if not hasattr(entry, "dnsRecord") or not entry.dnsRecord.values:
        return 0
    for record_blob in entry.dnsRecord.values:
        if isinstance(record_blob, bytes) and len(record_blob) >= 24:
            record_type = struct.unpack("<H", record_blob[2:4])[0]
            if record_type == 6:  # SOA record type
                # Serial is at offset 24 in SOA record (after 24-byte header)
                if len(record_blob) >= 28:
                    return struct.unpack("<I", record_blob[24:28])[0]
    return 0


def next_zone_update_serial(connection, zone_dn_str):
    """Get the next serial number to use for zone updates."""
    current_serial = get_zone_soa_serial(connection, zone_dn_str)
    return current_serial + 1


def build_ad_dns_record(ptr_value, ttl, serial=0):
    """Build AD-integrated DNS PTR record binary blob.

    Uses DNS_COUNT_NAME format for the PTR target name as required by
    Active Directory DNS storage format.
    """
    # PTR record data uses DNS_COUNT_NAME format (length + label_count + wire_format)
    record_data = encode_dns_count_name(ptr_value)

    # Build 24-byte DNS record header
    data_length = len(record_data)
    record_type = 12  # PTR
    version = 5
    rank = 240  # RANK_ZONE
    flags = 0

    header = struct.pack("<H", data_length)      # DataLength (2 bytes, little-endian)
    header += struct.pack("<H", record_type)     # Type (2 bytes, little-endian)
    header += struct.pack("B", version)          # Version (1 byte)
    header += struct.pack("B", rank)             # Rank (1 byte)
    header += struct.pack("<H", flags)           # Flags (2 bytes, little-endian)
    header += struct.pack("<I", serial)          # Serial (4 bytes, little-endian)
    header += struct.pack(">I", ttl)             # TtlSeconds (4 bytes, big-endian)
    header += struct.pack("<I", 0)               # Reserved (4 bytes)
    header += struct.pack("<I", 0)               # TimeStamp (4 bytes) - 0 for static record

    return header + record_data


def get_dns_node_object_category(connection):
    """Get the objectCategory DN for dnsNode objects from AD schema."""
    try:
        attrs = root_dse_attributes(connection)
        schema_nc = None
        if hasattr(connection.entries[0], 'schemaNamingContext') and connection.entries[0].schemaNamingContext.values:
            schema_nc = str(connection.entries[0].schemaNamingContext.values[0])
        elif 'schemaNamingContext' in connection.entries[0].entry_attributes_as_dict:
            vals = connection.entries[0].entry_attributes_as_dict['schemaNamingContext']
            schema_nc = str(vals[0]) if vals else None

        if schema_nc:
            return f"CN=Dns-Node,{schema_nc}"
    except Exception as e:
        logger.debug("Could not determine objectCategory for dnsNode: %s", e)
    return None


def update_ptr_record_via_ldap(server_name, zone_name, record_name, ptr_value, ttl):
    connection = None
    try:
        connection = open_ad_connection(server_name)
        zone_entry_dn = zone_dn(connection, zone_name)
        logger.debug("Looking for zone at DN: %s", zone_entry_dn)
        if not connection.search(zone_entry_dn, "(objectClass=*)", search_scope=BASE, attributes=["objectClass"]):
            raise RuntimeError(f"Zone {zone_name} was not found in Active Directory partition {dns_partition_dn(connection)}. Searched DN: {zone_entry_dn}")

        target_dn = node_dn(connection, zone_name, record_name)
        relative_name = relative_record_name(record_name, zone_name)

        # Get next zone serial for the record
        serial = next_zone_update_serial(connection, zone_entry_dn)
        record_bytes = build_ad_dns_record(ptr_value, ttl, serial=serial)

        exists = connection.search(target_dn, "(objectClass=dnsNode)", search_scope=BASE, attributes=["dnsRecord", "dNSTombstoned"])
        if exists:
            # Modify existing node: update dnsRecord and clear tombstone flag
            modifications = {
                "dnsRecord": [(MODIFY_REPLACE, [record_bytes])],
                "dNSTombstoned": [(MODIFY_REPLACE, [False])],
            }
            if not connection.modify(target_dn, modifications) or connection.result["description"] != "success":
                raise RuntimeError(f"LDAP modify failed for {target_dn}: {connection.result}")
            logger.debug("Modified existing dnsNode at %s", target_dn)
        else:
            # Create new dnsNode with proper attributes
            node_attrs = {
                "dc": relative_name,
                "name": relative_name,
                "dnsRecord": [record_bytes],
                "dNSTombstoned": False,
            }

            # Add objectCategory if we can determine it from schema
            object_category = get_dns_node_object_category(connection)
            if object_category:
                node_attrs["objectCategory"] = object_category

            add_ok = connection.add(
                target_dn,
                ["top", "dnsNode"],
                node_attrs,
            )
            if not add_ok or connection.result["description"] != "success":
                raise RuntimeError(f"LDAP add failed for {target_dn}: {connection.result}")
            logger.debug("Created new dnsNode at %s", target_dn)
    except LDAPException as exc:
        raise RuntimeError(f"LDAP update against {server_name} failed: {exc}") from exc
    finally:
        if connection is not None and connection.bound:
            connection.unbind()


def lookup_existing_ptr(server, record_name):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [server]
    resolver.port = dns_server_port()
    resolver.timeout = dns_timeout()
    resolver.lifetime = dns_timeout()

    try:
        answer = resolver.resolve(record_name, "PTR", tcp=use_tcp_for_dns(), raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []

    if answer.rrset is None:
        return []

    values = []
    for item in answer:
        target = getattr(item, "target", None)
        values.append(normalize_fqdn(target.to_text() if target is not None else item.to_text()))
    return values


def update_ptr_record_rfc2136(server, zone_name, record_name, ptr_value, ttl):
    keyring, key_name, key_algorithm = build_tsig_config()
    update = dns.update.Update(
        zone_name,
        keyring=keyring,
        keyname=key_name,
        keyalgorithm=key_algorithm,
    )
    update.replace(relative_record_name(record_name, zone_name), ttl, "PTR", ptr_value)

    query = dns.query.tcp if use_tcp_for_dns() else dns.query.udp
    response = query(update, server, port=dns_server_port(), timeout=dns_timeout())
    if response.rcode() != dns.rcode.NOERROR:
        raise RuntimeError(
            f"DNS update against {server} failed with rcode {dns.rcode.to_text(response.rcode())}"
        )


def update_ptr_record(server, zone_name, record_name, ptr_value, ttl):
    method = ad_update_method()
    if method == "rfc2136":
        update_ptr_record_rfc2136(server, zone_name, record_name, ptr_value, ttl)
        return
    if method == "ldap":
        update_ptr_record_via_ldap(server, zone_name, record_name, ptr_value, ttl)
        return
    raise RuntimeError(f"Unsupported AD_DNS_UPDATE_METHOD '{method}'")


def upsert_ptr_record(instance, config):
    expected_vpc_id = config.get("VpcId")
    if expected_vpc_id and instance.get("VpcId") != expected_vpc_id:
        logger.info(
            "Skipping instance %s in VPC %s because expected VPC is %s",
            instance["InstanceId"],
            instance.get("VpcId"),
            expected_vpc_id,
        )
        return {"instanceId": instance["InstanceId"], "status": "skipped-vpc"}

    if not has_required_tag(instance.get("Tags", []), config):
        logger.info("Skipping instance %s because the required automation tag is missing", instance["InstanceId"])
        return {"instanceId": instance["InstanceId"], "status": "skipped-tag"}

    private_ip = instance["PrivateIpAddress"]
    record_name = reverse_record_name(private_ip)
    ptr_value = normalize_ptr_value(instance)
    ttl = int(os.environ["PTR_RECORD_TTL"])
    lookup_servers = get_dns_servers(config)
    update_servers = ad_ldap_servers(config) if ad_update_method() == "ldap" else lookup_servers
    zone_name = normalize_fqdn(config["ReverseHostedZoneName"]) if config.get("ReverseHostedZoneName") else discover_reverse_zone(private_ip, lookup_servers)

    if not record_name.endswith(zone_name):
        raise RuntimeError(
            f"Computed record name {record_name} does not belong to reverse zone {zone_name}."
        )

    errors = []
    for server in lookup_servers:
        try:
            existing_values = lookup_existing_ptr(server, record_name)
            if existing_values == [ptr_value]:
                logger.info("PTR %s already points to %s on %s", record_name, ptr_value, server)
                return {
                    "instanceId": instance["InstanceId"],
                    "privateIp": private_ip,
                    "recordName": record_name,
                    "ptrValue": ptr_value,
                    "dnsServer": server,
                    "status": "already-present",
                }
        except (dns.exception.DNSException, OSError, RuntimeError) as exc:
            logger.warning("DNS server %s failed for record %s: %s", server, record_name, exc)
            errors.append(f"{server}: {exc}")

    for server in update_servers:
        try:
            update_ptr_record(server, zone_name, record_name, ptr_value, ttl)
            logger.info("Upserted PTR %s -> %s using DNS server %s", record_name, ptr_value, server)
            return {
                "instanceId": instance["InstanceId"],
                "privateIp": private_ip,
                "recordName": record_name,
                "ptrValue": ptr_value,
                "dnsServer": server,
                "zoneName": zone_name,
                "status": "upserted",
            }
        except (dns.exception.DNSException, OSError, RuntimeError) as exc:
            logger.warning("DNS server %s failed for record %s: %s", server, record_name, exc)
            errors.append(f"{server}: {exc}")

    raise RuntimeError(
        "Unable to update AD DNS on any configured server for "
        f"{record_name}. Errors: {'; '.join(errors)}"
    )


def extract_instance_ids(event):
    detail = event.get("detail", {})
    response_elements = detail.get("responseElements")
    if response_elements is None:
        return []
    instance_items = response_elements.get("instancesSet", {}).get("items", [])
    instance_ids = [item["instanceId"] for item in instance_items if item.get("instanceId")]
    return instance_ids


def handler(event, context):
    logger.info("Received event: %s", json.dumps(event))

    detail = event.get("detail", {})
    event_name = detail.get("eventName")
    if event_name != "RunInstances":
        return {"status": "ignored", "reason": "unsupported-event"}

    # Skip failed RunInstances events
    if detail.get("errorCode"):
        logger.info("Skipping failed RunInstances event: %s", detail.get("errorMessage"))
        return {"status": "ignored", "reason": "failed-launch"}

    account_id = event.get("account")
    if not account_id:
        raise RuntimeError("Event did not include a source account")

    config = get_spoke_config(account_id)
    region_name = event.get("region") or os.environ.get("AWS_REGION")
    ec2_client = assume_spoke_role(account_id, region_name)

    instance_ids = extract_instance_ids(event)
    if not instance_ids:
        logger.info("No instance IDs found in event")
        return {"status": "ignored", "reason": "no-instances"}

    results = []
    for instance_id in instance_ids:
        instance = wait_for_instance(ec2_client, instance_id)
        results.append(upsert_ptr_record(instance, config))

    return {"status": event_name, "results": results}
