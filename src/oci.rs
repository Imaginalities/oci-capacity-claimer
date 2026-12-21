use std::collections::HashMap;
use std::fs;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc2822;
use time::OffsetDateTime;

use crate::config::OciConfig;

#[derive(Debug)]
pub enum OciError {
    Service {
        status: u16,
        code: String,
        message: String,
    },
    Transport(String),
    Parse(String),
}

impl std::fmt::Display for OciError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OciError::Service {
                status,
                code,
                message,
            } => write!(f, "{} - {} - {}", status, code, message),
            OciError::Transport(m) => write!(f, "Transport error: {}", m),
            OciError::Parse(m) => write!(f, "Parse error: {}", m),
        }
    }
}

pub struct OciClient {
    agent: ureq::Agent,
    key_id: String,
    signing_key: SigningKey<Sha256>,
    identity_base: String,
    iaas_base: String,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize, Debug)]
pub struct Tenancy {
    pub name: String,
}

#[derive(Deserialize, Debug)]
pub struct User {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Volume {
    pub lifecycle_state: String,
    #[serde(rename = "sizeInGBs")]
    pub size_in_gbs: u64,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ShapeConfig {
    #[serde(default)]
    pub ocpus: f64,
    #[serde(rename = "memoryInGBs", default)]
    pub memory_in_gbs: f64,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Instance {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub shape: String,
    #[serde(default)]
    pub lifecycle_state: String,
    #[serde(default)]
    pub shape_config: Option<ShapeConfig>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct VnicAttachment {
    #[serde(default)]
    pub vnic_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct PrivateIp {
    pub id: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PublicIp {
    pub ip_address: String,
}

#[derive(Deserialize, Debug)]
pub struct AvailabilityDomain {
    pub name: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Subnet {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub cidr_block: String,
    #[serde(default)]
    pub prohibit_public_ip_on_vnic: bool,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Image {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub operating_system: String,
    #[serde(default)]
    pub operating_system_version: String,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LaunchInstanceRequest {
    pub availability_domain: String,
    pub compartment_id: String,
    pub display_name: String,
    pub shape: String,
    pub is_pv_encryption_in_transit_enabled: bool,
    pub metadata: HashMap<String, String>,
    pub create_vnic_details: CreateVnicDetails,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shape_config: Option<LaunchShapeConfig>,
    pub source_details: SourceDetails,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CreateVnicDetails {
    pub assign_public_ip: bool,
    pub subnet_id: String,
}

#[derive(Serialize, Debug)]
pub struct LaunchShapeConfig {
    pub ocpus: f64,
    #[serde(rename = "memoryInGBs")]
    pub memory_in_gbs: f64,
}

#[derive(Serialize, Debug)]
#[serde(tag = "sourceType")]
pub enum SourceDetails {
    #[serde(rename = "image", rename_all = "camelCase")]
    Image {
        image_id: String,
        #[serde(rename = "bootVolumeSizeInGBs", skip_serializing_if = "Option::is_none")]
        boot_volume_size_in_gbs: Option<u64>,
    },
    #[serde(rename = "bootVolume", rename_all = "camelCase")]
    BootVolume { boot_volume_id: String },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GetPublicIpReq<'a> {
    private_ip_id: &'a str,
}

fn extract_pem_block(raw: &str) -> &str {
    let start = raw.find("-----BEGIN ").unwrap_or(0);
    let rest = &raw[start..];
    if let Some(end_marker) = rest.find("-----END ") {
        let after = &rest[end_marker..];
        if let Some(rel_end) = after.find("-----\n") {
            return &rest[..end_marker + rel_end + 5];
        }
        if let Some(rel_end) = after.find("-----\r\n") {
            return &rest[..end_marker + rel_end + 5];
        }
        if let Some(rel_end) = after[9..].find("-----") {
            return &rest[..end_marker + 9 + rel_end + 5];
        }
    }
    rest.trim()
}

fn load_private_key(path: &std::path::Path) -> Result<RsaPrivateKey, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read OCI private key {}: {}", path.display(), e))?;
    let pem = extract_pem_block(&raw);
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|e| {
            format!(
                "Failed to parse RSA private key {} (expected unencrypted PKCS#8 or PKCS#1 PEM): {}",
                path.display(),
                e
            )
        })
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn http_date_gmt() -> String {
    let now = OffsetDateTime::now_utc();
    // RFC2822 outputs "+0000"; OCI expects IMF-fixdate ending in "GMT"
    let s = now.format(&Rfc2822).unwrap_or_default();
    if let Some(stripped) = s.strip_suffix("+0000") {
        format!("{}GMT", stripped)
    } else {
        s
    }
}

fn extract_host(base_url: &str) -> Result<String, String> {
    let without_scheme = base_url
        .strip_prefix("https://")
        .or_else(|| base_url.strip_prefix("http://"))
        .ok_or_else(|| format!("Invalid base URL: {}", base_url))?;
    Ok(without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .to_string())
}

impl OciClient {
    pub fn new(
        cfg: &OciConfig,
        identity_override: Option<String>,
        iaas_override: Option<String>,
    ) -> Result<Self, String> {
        let priv_key = load_private_key(&cfg.key_file)?;
        let signing_key = SigningKey::<Sha256>::new(priv_key);
        let key_id = format!("{}/{}/{}", cfg.tenancy, cfg.user, cfg.fingerprint);
        let identity_base = identity_override
            .unwrap_or_else(|| format!("https://identity.{}.oraclecloud.com", cfg.region));
        let iaas_base =
            iaas_override.unwrap_or_else(|| format!("https://iaas.{}.oraclecloud.com", cfg.region));

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(30))
            .timeout_write(Duration::from_secs(15))
            .max_idle_connections(2)
            .max_idle_connections_per_host(1)
            .build();

        Ok(Self {
            agent,
            key_id,
            signing_key,
            identity_base,
            iaas_base,
        })
    }

    pub fn build_auth_header(
        &self,
        method: &str,
        target: &str,
        host: &str,
        date: &str,
        body: Option<&[u8]>,
    ) -> (String, Option<(String, String)>) {
        let method_lower = method.to_ascii_lowercase();
        let (headers_list, signing_string, body_headers) = if let Some(b) = body {
            let digest = Sha256::digest(b);
            let sha_b64 = B64.encode(digest);
            let len_str = b.len().to_string();
            let ss = format!(
                "(request-target): {} {}\ndate: {}\nhost: {}\ncontent-length: {}\ncontent-type: application/json\nx-content-sha256: {}",
                method_lower, target, date, host, len_str, sha_b64
            );
            (
                "(request-target) date host content-length content-type x-content-sha256",
                ss,
                Some((len_str, sha_b64)),
            )
        } else {
            let ss = format!(
                "(request-target): {} {}\ndate: {}\nhost: {}",
                method_lower, target, date, host
            );
            ("(request-target) date host", ss, None)
        };

        let sig = self.signing_key.sign(signing_string.as_bytes());
        let sig_b64 = B64.encode(sig.to_bytes());
        let auth = format!(
            "Signature version=\"1\",headers=\"{}\",keyId=\"{}\",algorithm=\"rsa-sha256\",signature=\"{}\"",
            headers_list, self.key_id, sig_b64
        );
        (auth, body_headers)
    }

    fn request_json<T: for<'de> Deserialize<'de>>(
        &self,
        base: &str,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<T, OciError> {
        let host = extract_host(base).map_err(OciError::Transport)?;
        let date = http_date_gmt();
        let (auth, body_headers) = self.build_auth_header(method, target, &host, &date, body);
        let url = format!("{}{}", base, target);

        let mut req = self
            .agent
            .request(method, &url)
            .set("Date", &date)
            .set("Host", &host)
            .set("Authorization", &auth)
            .set("Accept", "application/json");

        let resp = if let (Some(b), Some((len_str, sha_b64))) = (body, body_headers) {
            req = req
                .set("Content-Type", "application/json")
                .set("Content-Length", &len_str)
                .set("x-content-sha256", &sha_b64);
            req.send_bytes(b)
        } else {
            req.call()
        };

        match resp {
            Ok(ok_resp) => {
                let text = ok_resp
                    .into_string()
                    .map_err(|e| OciError::Transport(e.to_string()))?;
                serde_json::from_str::<T>(&text)
                    .map_err(|e| OciError::Parse(format!("{}: {}", e, &text[..text.len().min(300)])))
            }
            Err(ureq::Error::Status(status, err_resp)) => {
                let text = err_resp.into_string().unwrap_or_default();
                let parsed = serde_json::from_str::<ErrorBody>(&text).unwrap_or(ErrorBody {
                    code: "Unknown".into(),
                    message: text,
                });
                Err(OciError::Service {
                    status,
                    code: parsed.code,
                    message: parsed.message,
                })
            }
            Err(ureq::Error::Transport(t)) => Err(OciError::Transport(t.to_string())),
        }
    }

    pub fn get_tenancy(&self, tenancy_id: &str) -> Result<Tenancy, OciError> {
        let target = format!("/20160918/tenancies/{}", percent_encode(tenancy_id));
        self.request_json(&self.identity_base, "GET", &target, None)
    }

    pub fn list_users(&self, compartment_id: &str) -> Result<Vec<User>, OciError> {
        let target = format!(
            "/20160918/users?compartmentId={}",
            percent_encode(compartment_id)
        );
        self.request_json(&self.identity_base, "GET", &target, None)
    }

    pub fn list_availability_domains(
        &self,
        compartment_id: &str,
    ) -> Result<Vec<AvailabilityDomain>, OciError> {
        let target = format!(
            "/20160918/availabilityDomains?compartmentId={}",
            percent_encode(compartment_id)
        );
        self.request_json(&self.identity_base, "GET", &target, None)
    }

    pub fn list_volumes(&self, compartment_id: &str) -> Result<Vec<Volume>, OciError> {
        let target = format!(
            "/20160918/volumes?compartmentId={}",
            percent_encode(compartment_id)
        );
        self.request_json(&self.iaas_base, "GET", &target, None)
    }

    pub fn list_boot_volumes(
        &self,
        ad: &str,
        compartment_id: &str,
    ) -> Result<Vec<Volume>, OciError> {
        let target = format!(
            "/20160918/bootVolumes?availabilityDomain={}&compartmentId={}",
            percent_encode(ad),
            percent_encode(compartment_id)
        );
        self.request_json(&self.iaas_base, "GET", &target, None)
    }

    pub fn list_instances(&self, compartment_id: &str) -> Result<Vec<Instance>, OciError> {
        let target = format!(
            "/20160918/instances?compartmentId={}",
            percent_encode(compartment_id)
        );
        self.request_json(&self.iaas_base, "GET", &target, None)
    }

    pub fn list_subnets(&self, compartment_id: &str) -> Result<Vec<Subnet>, OciError> {
        let target = format!(
            "/20160918/subnets?compartmentId={}",
            percent_encode(compartment_id)
        );
        self.request_json(&self.iaas_base, "GET", &target, None)
    }

    pub fn list_images(
        &self,
        compartment_id: &str,
        shape: &str,
        operating_system: Option<&str>,
    ) -> Result<Vec<Image>, OciError> {
        let mut target = format!(
            "/20160918/images?compartmentId={}&shape={}&sortBy=TIMECREATED&sortOrder=DESC&limit=30",
            percent_encode(compartment_id),
            percent_encode(shape)
        );
        if let Some(os) = operating_system {
            target.push_str("&operatingSystem=");
            target.push_str(&percent_encode(os));
        }
        self.request_json(&self.iaas_base, "GET", &target, None)
    }

    pub fn launch_instance(&self, req: &LaunchInstanceRequest) -> Result<Instance, OciError> {
        let body = serde_json::to_vec(req).map_err(|e| OciError::Parse(e.to_string()))?;
        self.request_json(&self.iaas_base, "POST", "/20160918/instances", Some(&body))
    }

    pub fn list_vnic_attachments(
        &self,
        compartment_id: &str,
        instance_id: &str,
    ) -> Result<Vec<VnicAttachment>, OciError> {
        let target = format!(
            "/20160918/vnicAttachments?compartmentId={}&instanceId={}",
            percent_encode(compartment_id),
            percent_encode(instance_id)
        );
        self.request_json(&self.iaas_base, "GET", &target, None)
    }

    pub fn list_private_ips(
        &self,
        subnet_id: &str,
        vnic_id: &str,
    ) -> Result<Vec<PrivateIp>, OciError> {
        let target = format!(
            "/20160918/privateIps?subnetId={}&vnicId={}",
            percent_encode(subnet_id),
            percent_encode(vnic_id)
        );
        self.request_json(&self.iaas_base, "GET", &target, None)
    }

    pub fn get_public_ip_by_private_ip_id(&self, private_ip_id: &str) -> Result<PublicIp, OciError> {
        let body = serde_json::to_vec(&GetPublicIpReq { private_ip_id })
            .map_err(|e| OciError::Parse(e.to_string()))?;
        self.request_json(
            &self.iaas_base,
            "POST",
            "/20160918/publicIps/actions/getByPrivateIpId",
            Some(&body),
        )
    }
}
