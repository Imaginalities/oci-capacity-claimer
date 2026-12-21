use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct OciConfig {
    pub user: String,
    pub fingerprint: String,
    pub tenancy: String,
    pub region: String,
    pub key_file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub availability_domains: Vec<String>,
    pub display_name: String,
    pub compartment_id: String,
    pub subnet_id: String,
    pub ssh_authorized_keys: String,
    pub image_id: Option<String>,
    pub boot_volume_size_in_gbs: Option<u64>,
    pub boot_volume_id: Option<String>,
    pub bot_token: Option<String>,
    pub telegram_uid: Option<String>,
    pub discord_webhook_url: Option<String>,
    pub discord_mention: Option<String>,
    pub ocpus: u32,
    pub memory_in_gbs: u32,
    pub shape: String,
    pub minimum_time_interval: u64,
}

fn is_placeholder(v: &str) -> bool {
    let t = v.trim();
    t.is_empty() || t.eq_ignore_ascii_case("xxxx")
}

pub fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(p)
}

pub fn parse_dotenv(path: &Path) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(map),
        Err(e) => return Err(format!("Failed to read {}: {}", path.display(), e)),
    };
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let mut val = v.trim().to_string();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = val[1..val.len() - 1].to_string();
        }
        map.insert(key, val);
    }
    Ok(map)
}

fn get_var(dotenv: &HashMap<String, String>, key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .or_else(|| dotenv.get(key).cloned())
        .map(|s| s.trim().to_string())
        .filter(|s| !is_placeholder(s))
}

pub fn load_oci_config(path: &Path, profile: &str) -> Result<OciConfig, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read OCI config {}: {}", path.display(), e))?;
    let mut in_section = false;
    let mut kvs = HashMap::new();
    let target_header = format!("[{}]", profile);

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == target_header;
            continue;
        }
        if in_section {
            if let Some((k, v)) = line.split_once('=') {
                kvs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
    }

    let req = |k: &str| -> Result<String, String> {
        kvs.get(k)
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| format!("Missing '{}' in [{}] of {}", k, profile, path.display()))
    };

    if let Some(pp) = kvs.get("pass_phrase") {
        if !pp.is_empty() {
            return Err("Encrypted OCI private keys (pass_phrase) are not supported; generate an unencrypted key or decrypt with `openssl rsa`".into());
        }
    }

    let key_raw = req("key_file")?;
    let key_path = {
        let expanded = expand_tilde(&key_raw);
        if expanded.is_relative() {
            path.parent()
                .unwrap_or_else(|| Path::new("."))
                .join(expanded)
        } else {
            expanded
        }
    };

    Ok(OciConfig {
        user: req("user")?,
        fingerprint: req("fingerprint")?,
        tenancy: req("tenancy")?,
        region: req("region")?,
        key_file: key_path,
    })
}

pub fn load_app_config(env_path: &Path, default_tenancy: &str) -> Result<AppConfig, String> {
    let dotenv = parse_dotenv(env_path)?;

    let ads_raw = get_var(&dotenv, "AVAILABILITY_DOMAINS")
        .ok_or("Missing AVAILABILITY_DOMAINS")?;
    let availability_domains: Vec<String> = ads_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if availability_domains.is_empty() {
        return Err("AVAILABILITY_DOMAINS is empty".into());
    }

    let display_name = get_var(&dotenv, "DISPLAY_NAME").ok_or("Missing DISPLAY_NAME")?;
    let compartment_id = get_var(&dotenv, "COMPARTMENT_ID")
        .unwrap_or_else(|| default_tenancy.to_string());
    let subnet_id = get_var(&dotenv, "SUBNET_ID").ok_or("Missing SUBNET_ID")?;

    let ssh_raw = get_var(&dotenv, "SSH_AUTHORIZED_KEYS")
        .ok_or("Missing SSH_AUTHORIZED_KEYS")?;
    let ssh_authorized_keys = if ssh_raw.starts_with('/') || ssh_raw.starts_with("~/") {
        let p = expand_tilde(&ssh_raw);
        fs::read_to_string(&p)
            .map_err(|e| format!("Failed to read SSH_AUTHORIZED_KEYS file {}: {}", p.display(), e))?
            .trim()
            .to_string()
    } else {
        ssh_raw
    };

    let image_id = get_var(&dotenv, "IMAGE_ID");
    let boot_volume_id = get_var(&dotenv, "BOOT_VOLUME_ID");
    if image_id.is_none() && boot_volume_id.is_none() {
        return Err("Either IMAGE_ID or BOOT_VOLUME_ID must be set".into());
    }

    let boot_volume_size_in_gbs = match get_var(&dotenv, "BOOT_VOLUME_SIZE_IN_GBS") {
        Some(v) => Some(
            v.parse::<u64>()
                .map_err(|_| format!("Invalid BOOT_VOLUME_SIZE_IN_GBS: {}", v))?,
        ),
        None => None,
    };

    let ocpus = get_var(&dotenv, "OCPUS")
        .unwrap_or_else(|| "2".into())
        .parse::<u32>()
        .map_err(|_| "Invalid OCPUS")?;
    let memory_in_gbs = get_var(&dotenv, "MEMORY_IN_GBS")
        .unwrap_or_else(|| "12".into())
        .parse::<u32>()
        .map_err(|_| "Invalid MEMORY_IN_GBS")?;
    let shape = get_var(&dotenv, "SHAPE").unwrap_or_else(|| "VM.Standard.A1.Flex".into());
    let minimum_time_interval = get_var(&dotenv, "MINIMUM_TIME_INTERVAL")
        .unwrap_or_else(|| "1".into())
        .parse::<u64>()
        .map_err(|_| "Invalid MINIMUM_TIME_INTERVAL")?
        .max(1);

    Ok(AppConfig {
        availability_domains,
        display_name,
        compartment_id,
        subnet_id,
        ssh_authorized_keys,
        image_id,
        boot_volume_size_in_gbs,
        boot_volume_id,
        bot_token: get_var(&dotenv, "BOT_TOKEN"),
        telegram_uid: get_var(&dotenv, "UID"),
        discord_webhook_url: get_var(&dotenv, "DISCORD_WEBHOOK_URL"),
        discord_mention: get_var(&dotenv, "DISCORD_MENTION"),
        ocpus,
        memory_in_gbs,
        shape,
        minimum_time_interval,
    })
}
