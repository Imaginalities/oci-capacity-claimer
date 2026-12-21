mod config;
mod oci;
mod telegram;

use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::Duration;

use time::format_description::parse_borrowed;
use time::OffsetDateTime;

use crate::config::{load_app_config, load_oci_config, parse_dotenv, AppConfig, OciConfig};
use crate::oci::{
    CreateVnicDetails, LaunchInstanceRequest, LaunchShapeConfig, OciClient, OciError, SourceDetails,
};
use crate::telegram::{send_discord_webhook, TelegramClient};

fn utc_now_str() -> String {
    let fmt = parse_borrowed::<2>("[year]-[month]-[day] [hour]:[minute]:[second]").unwrap();
    OffsetDateTime::now_utc()
        .format(&fmt)
        .unwrap_or_else(|_| "unknown".into())
}

fn log_info(msg: &str) {
    println!("[INFO] {} - {}", utc_now_str(), msg);
}

fn log_error(msg: &str) {
    eprintln!("[ERROR] {} - {}", utc_now_str(), msg);
}

fn is_active(state: &str) -> bool {
    !matches!(state, "TERMINATING" | "TERMINATED")
}

fn free_tier_limits(shape: &str) -> (u32, u32) {
    if shape == "VM.Standard.E2.1.Micro" {
        (2, 2)
    } else {
        (4, 24)
    }
}

fn resolve_oci_config_path(env_path: &PathBuf, cli_config: Option<&PathBuf>) -> (PathBuf, String) {
    if let Some(p) = cli_config {
        let profile = env::var("OCI_CONFIG_PROFILE").unwrap_or_else(|_| "DEFAULT".into());
        return (p.clone(), profile);
    }
    let dotenv = parse_dotenv(env_path).unwrap_or_default();
    let cfg_path = env::var("OCI_CONFIG_FILE")
        .ok()
        .or_else(|| dotenv.get("OCI_CONFIG_FILE").cloned())
        .filter(|s| !s.trim().is_empty())
        .map(|s| config::expand_tilde(s.trim()))
        .unwrap_or_else(|| PathBuf::from("./config"));
    let profile = env::var("OCI_CONFIG_PROFILE")
        .ok()
        .or_else(|| dotenv.get("OCI_CONFIG_PROFILE").cloned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "DEFAULT".into());
    (cfg_path, profile)
}

fn run_discover(client: &OciClient, oci_cfg: &OciConfig, compartment_id: &str) -> Result<(), String> {
    log_info("Discovering OCI resources...");
    if let Ok(t) = client.get_tenancy(&oci_cfg.tenancy) {
        println!("Tenancy: {} ({})", t.name, oci_cfg.tenancy);
    }
    let ads = client
        .list_availability_domains(&oci_cfg.tenancy)
        .map_err(|e| format!("list_availability_domains failed: {}", e))?;
    let ad_names: Vec<String> = ads.into_iter().map(|a| a.name).collect();
    println!("AVAILABILITY_DOMAINS={}", ad_names.join(","));

    match client.list_subnets(compartment_id) {
        Ok(subnets) => {
            println!("\nSubnets in compartment {}:", compartment_id);
            for s in subnets {
                let kind = if s.prohibit_public_ip_on_vnic {
                    "PRIVATE"
                } else {
                    "PUBLIC"
                };
                println!("  [{}] {} ({}) -> {}", kind, s.display_name, s.cidr_block, s.id);
            }
        }
        Err(e) => log_error(&format!("list_subnets failed: {}", e)),
    }

    match client.list_instances(compartment_id) {
        Ok(insts) => {
            println!("\nExisting instances in compartment {}:", compartment_id);
            if insts.is_empty() {
                println!("  (none)");
            }
            for inst in insts {
                let (o, m) = inst
                    .shape_config
                    .as_ref()
                    .map(|s| (s.ocpus, s.memory_in_gbs))
                    .unwrap_or((0.0, 0.0));
                println!(
                    "  {} | {} ({} OCPU, {} GB) | State: {} | {}",
                    inst.display_name, inst.shape, o, m, inst.lifecycle_state, inst.id
                );
            }
        }
        Err(e) => log_error(&format!("list_instances failed: {}", e)),
    }

    match client.list_images(compartment_id, "VM.Standard.A1.Flex", Some("Canonical Ubuntu")) {
        Ok(images) => {
            println!("\nCanonical Ubuntu VM.Standard.A1.Flex images:");
            for img in images {
                println!(
                    "  {} ({} {}) -> {}",
                    img.display_name, img.operating_system, img.operating_system_version, img.id
                );
            }
        }
        Err(e) => log_error(&format!("list_images failed: {}", e)),
    }
    Ok(())
}

fn build_launch_request(app: &AppConfig, ad: &str) -> LaunchInstanceRequest {
    let mut metadata = HashMap::new();
    metadata.insert(
        "ssh_authorized_keys".into(),
        app.ssh_authorized_keys.clone(),
    );

    let source_details = if let Some(ref img) = app.image_id {
        SourceDetails::Image {
            image_id: img.clone(),
            boot_volume_size_in_gbs: app.boot_volume_size_in_gbs,
        }
    } else {
        SourceDetails::BootVolume {
            boot_volume_id: app.boot_volume_id.clone().unwrap_or_default(),
        }
    };

    let shape_config = if app.shape.ends_with(".Flex") {
        Some(LaunchShapeConfig {
            ocpus: app.ocpus as f64,
            memory_in_gbs: app.memory_in_gbs as f64,
        })
    } else {
        None
    };

    LaunchInstanceRequest {
        availability_domain: ad.to_string(),
        compartment_id: app.compartment_id.clone(),
        display_name: app.display_name.clone(),
        shape: app.shape.clone(),
        is_pv_encryption_in_transit_enabled: true,
        metadata,
        create_vnic_details: CreateVnicDetails {
            assign_public_ip: true,
            subnet_id: app.subnet_id.clone(),
        },
        shape_config,
        source_details,
    }
}

fn fetch_public_ip(client: &OciClient, compartment_id: &str, subnet_id: &str, instance_id: &str, wait_secs: u64) -> String {
    if wait_secs > 0 {
        thread::sleep(Duration::from_secs(wait_secs));
    }
    for attempt in 1..=6 {
        if let Ok(vnics) = client.list_vnic_attachments(compartment_id, instance_id) {
            if let Some(vnic_id) = vnics.into_iter().find_map(|v| v.vnic_id) {
                if let Ok(pips) = client.list_private_ips(subnet_id, &vnic_id) {
                    if let Some(pip) = pips.into_iter().next() {
                        if let Ok(pub_ip) = client.get_public_ip_by_private_ip_id(&pip.id) {
                            return pub_ip.ip_address;
                        }
                    }
                }
            }
        }
        if attempt < 6 && wait_secs > 0 {
            thread::sleep(Duration::from_secs(10));
        }
    }
    "unknown (check OCI console)".into()
}

fn run_claimer(
    client: &OciClient,
    oci_cfg: &OciConfig,
    app: &AppConfig,
    tg: Option<&TelegramClient>,
    dry_run: bool,
    post_launch_wait_secs: u64,
) -> Result<(), String> {
    log_info("#####################################################");
    log_info(&format!(
        "Start spawning instance {} - {} ocpus - {} GB",
        app.shape, app.ocpus, app.memory_in_gbs
    ));

    let cloud_name = client
        .get_tenancy(&oci_cfg.tenancy)
        .map(|t| t.name)
        .unwrap_or_else(|e| {
            log_error(&format!("get_tenancy failed (continuing): {}", e));
            oci_cfg.tenancy.clone()
        });
    let email = client
        .list_users(&oci_cfg.tenancy)
        .ok()
        .and_then(|users| {
            users
                .into_iter()
                .find_map(|u| u.email.filter(|e| !e.is_empty()).or(u.name))
        })
        .unwrap_or_else(|| "unknown".into());

    if app.image_id.is_some() {
        log_info("Checking available storage in account");
        let mut total_vol_gb: u64 = 0;
        let vols = client
            .list_volumes(&app.compartment_id)
            .map_err(|e| format!("list_volumes failed (check config/credentials): {}", e))?;
        for v in vols {
            if is_active(&v.lifecycle_state) {
                total_vol_gb += v.size_in_gbs;
            }
        }
        for ad in &app.availability_domains {
            let bvols = client
                .list_boot_volumes(ad, &app.compartment_id)
                .map_err(|e| format!("list_boot_volumes({}) failed: {}", ad, e))?;
            for bv in bvols {
                if is_active(&bv.lifecycle_state) {
                    total_vol_gb += bv.size_in_gbs;
                }
            }
        }
        let free_storage = 200i64 - total_vol_gb as i64;
        let required_storage = app.boot_volume_size_in_gbs.unwrap_or(47) as i64;
        if free_storage < required_storage {
            return Err(format!(
                "Only {} GB free out of 200 GB. {} GB needed. SCRIPT STOPPED",
                free_storage, required_storage
            ));
        }
    }

    log_info("Checking current instances");
    let instances = client
        .list_instances(&app.compartment_id)
        .map_err(|e| format!("list_instances failed: {}", e))?;

    let mut total_ocpus: u32 = 0;
    let mut total_mem: u32 = 0;
    let mut active_names: Vec<String> = Vec::new();

    if instances.is_empty() {
        log_info("No instances found!");
    } else {
        log_info(&format!("{} instance(s) found!", instances.len()));
        for inst in &instances {
            let (ocpu, mem) = inst
                .shape_config
                .as_ref()
                .map(|s| (s.ocpus as u32, s.memory_in_gbs as u32))
                .unwrap_or((0, 0));
            log_info(&format!(
                "{} - {} - {} ocpus - {} GB | State: {}",
                inst.display_name, inst.shape, ocpu, mem, inst.lifecycle_state
            ));
            if is_active(&inst.lifecycle_state) {
                active_names.push(inst.display_name.clone());
                if inst.shape == app.shape {
                    total_ocpus += ocpu;
                    total_mem += mem;
                }
            }
        }
    }

    let (max_ocpus, max_mem) = free_tier_limits(&app.shape);
    log_info(&format!(
        "Total ocpus: {} | Total memory: {} GB || Free: {} ocpus, {} GB memory",
        total_ocpus,
        total_mem,
        max_ocpus.saturating_sub(total_ocpus),
        max_mem.saturating_sub(total_mem)
    ));

    if total_ocpus + app.ocpus > max_ocpus || total_mem + app.memory_in_gbs > max_mem {
        return Err(format!(
            "Free-tier resource limit exceeded ({} OCPUs / {} GB max). SCRIPT STOPPED",
            max_ocpus, max_mem
        ));
    }
    if active_names.iter().any(|n| n == &app.display_name) {
        return Err(format!(
            "Duplicate active display name '{}' detected. SCRIPT STOPPED",
            app.display_name
        ));
    }

    log_info(&format!(
        "Precheck passed! Ready to create instance: {} ocpus, {} GB",
        app.ocpus, app.memory_in_gbs
    ));

    if dry_run {
        let sample = build_launch_request(app, &app.availability_domains[0]);
        log_info(&format!(
            "Dry-run OK. Sample payload: {}",
            serde_json::to_string(&sample).unwrap_or_default()
        ));
        return Ok(());
    }

    let msg_id = tg.and_then(|t| {
        let msg = format!(
            "Cloud Account: {}\nEmail: {}\nNumber of Retry: 0\nBot Status: Running\nLast Checked (UTC): {}",
            cloud_name,
            email,
            utc_now_str()
        );
        t.send_message(&msg)
    });

    let mut wait_s = app.minimum_time_interval;
    let mut total_count: u64 = 0;
    let mut j_count: u64 = 0;
    let mut tc: u64 = 0;
    let mut oc: u64 = 0;

    loop {
        for ad in &app.availability_domains {
            let req = build_launch_request(app, ad);
            match client.launch_instance(&req) {
                Ok(inst) => {
                    let public_ip = fetch_public_ip(
                        client,
                        &app.compartment_id,
                        &app.subnet_id,
                        &inst.id,
                        post_launch_wait_secs,
                    );
                    total_count += 1;
                    log_info(&format!(
                        "\"{}\" VPS created successfully! IP: {}, Retries: {}, Cloud: {}, Email: {}",
                        app.display_name, public_ip, total_count, cloud_name, email
                    ));
                    if let Some(t) = tg {
                        let success_msg = format!(
                            "\"{}\" VPS created successfully!\nCloud Account: {}\nEmail: {}\nNumber of Retry: {}\nVPS IP: {}",
                            app.display_name, cloud_name, email, total_count, public_ip
                        );
                        for _ in 0..10 {
                            if let Some(id) = msg_id {
                                let _ = t.delete_message(id);
                            }
                            if t.send_message(&success_msg).is_some() {
                                break;
                            }
                            thread::sleep(Duration::from_secs(5));
                        }
                    }
                    if let Some(ref webhook_url) = app.discord_webhook_url {
                        let mention_prefix = app
                            .discord_mention
                            .as_deref()
                            .map(|m| format!("{}\n", m))
                            .unwrap_or_default();
                        let discord_msg = format!(
                            "{}\"{}\" VPS created successfully!\nCloud Account: {}\nShape: {} ({} OCPUs, {} GB RAM)\nRetries: {}\nVPS IP: `{}`",
                            mention_prefix,
                            app.display_name,
                            cloud_name,
                            app.shape,
                            app.ocpus,
                            app.memory_in_gbs,
                            total_count,
                            public_ip
                        );
                        for attempt in 1..=10 {
                            match send_discord_webhook(webhook_url, &discord_msg) {
                                Ok(()) => {
                                    log_info("Discord webhook notification sent!");
                                    break;
                                }
                                Err(e) => {
                                    log_error(&format!(
                                        "Discord webhook attempt {}/10 failed: {}",
                                        attempt, e
                                    ));
                                    if attempt < 10 {
                                        thread::sleep(Duration::from_secs(5));
                                    }
                                }
                            }
                        }
                    }
                    return Ok(());
                }
                Err(err) => {
                    total_count += 1;
                    j_count += 1;
                    if j_count >= 10 {
                        j_count = 0;
                        if let (Some(t), Some(id)) = (tg, msg_id) {
                            let msg = format!(
                                "Cloud Account: {}\nEmail: {}\nNumber of Retry: {}\nBot Status: Running\nLast Checked (UTC): {}",
                                cloud_name,
                                email,
                                total_count,
                                utc_now_str()
                            );
                            let _ = t.edit_message(id, &msg);
                        }
                    }

                    match &err {
                        OciError::Service { status: 429, .. } => {
                            oc = 0;
                            tc += 1;
                            if tc >= 2 {
                                wait_s = (wait_s + 1).min(60);
                                tc = 0;
                            }
                        }
                        OciError::Service { status: 401 | 403, .. } => {
                            log_error(&format!(
                                "Auth error ({}). Waiting 15s before retry (count: {})",
                                err, total_count
                            ));
                            thread::sleep(Duration::from_secs(15));
                            continue;
                        }
                        OciError::Service { .. } => {
                            tc = 0;
                            if wait_s > app.minimum_time_interval {
                                oc += 1;
                            }
                            if oc >= 2 {
                                wait_s = wait_s.saturating_sub(1).max(app.minimum_time_interval);
                                oc = 0;
                            }
                        }
                        _ => {}
                    }

                    log_info(&format!(
                        "{}. Retrying after {}s. Retry count: {}",
                        err, wait_s, total_count
                    ));
                    thread::sleep(Duration::from_secs(wait_s));
                }
            }
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            return String::from_utf8_lossy(&data).into_owned();
        }
        data.extend_from_slice(&chunk[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers_str = String::from_utf8_lossy(&data[..header_end]);
    let content_len: usize = headers_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while data.len() < header_end + content_len {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&data).into_owned()
}

fn run_self_test() -> Result<(), String> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::signature::Verifier;
    use rsa::RsaPrivateKey;
    use sha2::Sha256;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct UrandomRng(std::fs::File);
    impl rsa::rand_core::RngCore for UrandomRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            self.0.read_exact(dest).expect("read /dev/urandom");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.0
                .read_exact(dest)
                .map_err(|e| rsa::rand_core::Error::new(e))
        }
    }
    impl rsa::rand_core::CryptoRng for UrandomRng {}

    let mut rng = UrandomRng(std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?);
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).map_err(|e| e.to_string())?;
    let verifying_key = VerifyingKey::<Sha256>::new(priv_key.to_public_key());
    let pem = priv_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::CRLF)
        .map_err(|e| e.to_string())?;
    let pem_with_oci_footer = format!("{}OCI_API_KEY", pem.as_str());
    let tmp_key = PathBuf::from("/tmp/oci_claimer_selftest.pem");
    std::fs::write(&tmp_key, pem_with_oci_footer.as_bytes()).map_err(|e| e.to_string())?;

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let launch_calls = Arc::new(AtomicUsize::new(0));
    let launch_calls_srv = Arc::clone(&launch_calls);
    let discord_called = Arc::new(AtomicUsize::new(0));
    let discord_called_srv = Arc::clone(&discord_called);

    let srv = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let req = read_http_request(&mut stream);
            let first_line = req.lines().next().unwrap_or("");
            let has_sig = req.contains("Authorization: Signature version=\"1\"");

            let (status, body) = if first_line.starts_with("GET /20160918/tenancies/") {
                assert!(has_sig, "Missing OCI signature on GET tenancy");
                ("200 OK", r#"{"name":"test-cloud"}"#.to_string())
            } else if first_line.starts_with("GET /20160918/users?") {
                ("200 OK", r#"[{"email":"user@example.com"}]"#.to_string())
            } else if first_line.starts_with("GET /20160918/volumes?") {
                ("200 OK", r#"[]"#.to_string())
            } else if first_line.starts_with("GET /20160918/bootVolumes?") {
                ("200 OK", r#"[{"lifecycleState":"AVAILABLE","sizeInGBs":47}]"#.to_string())
            } else if first_line.starts_with("GET /20160918/instances?") {
                ("200 OK", r#"[]"#.to_string())
            } else if first_line.starts_with("POST /20160918/instances ") {
                assert!(has_sig, "Missing OCI signature on POST instances");
                let mut hdrs = HashMap::new();
                for line in req.split("\r\n\r\n").next().unwrap_or("").lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let auth = hdrs.get("authorization").expect("auth header");
                let sig_b64 = auth
                    .split("signature=\"")
                    .nth(1)
                    .and_then(|s| s.split('"').next())
                    .expect("signature field");
                let signing_str = format!(
                    "(request-target): post /20160918/instances\ndate: {}\nhost: {}\ncontent-length: {}\ncontent-type: {}\nx-content-sha256: {}",
                    hdrs["date"], hdrs["host"], hdrs["content-length"], hdrs["content-type"], hdrs["x-content-sha256"]
                );
                let sig_bytes = B64.decode(sig_b64).expect("b64 sig");
                let sig = Signature::try_from(sig_bytes.as_slice()).expect("rsa sig");
                verifying_key
                    .verify(signing_str.as_bytes(), &sig)
                    .expect("OCI RSA-SHA256 signature verification failed");
                assert!(req.contains("\"ocpus\":2.0") && req.contains("\"memoryInGBs\":12.0"));
                let c = launch_calls_srv.fetch_add(1, Ordering::SeqCst);
                if c == 0 {
                    ("500 Internal Server Error", r#"{"code":"InternalError","message":"Out of host capacity."}"#.to_string())
                } else if c == 1 {
                    ("429 Too Many Requests", r#"{"code":"TooManyRequests","message":"Too many requests"}"#.to_string())
                } else {
                    ("200 OK", r#"{"id":"ocid1.instance.oc1..mock123"}"#.to_string())
                }
            } else if first_line.starts_with("GET /20160918/vnicAttachments?") {
                ("200 OK", r#"[{"vnicId":"ocid1.vnic.oc1..mock"}]"#.to_string())
            } else if first_line.starts_with("GET /20160918/privateIps?") {
                ("200 OK", r#"[{"id":"ocid1.privateip.oc1..mock"}]"#.to_string())
            } else if first_line.starts_with("POST /20160918/publicIps/actions/getByPrivateIpId") {
                ("200 OK", r#"{"ipAddress":"129.150.1.2"}"#.to_string())
            } else if first_line.contains("/botTEST/sendMessage") {
                ("200 OK", r#"{"ok":true,"result":{"message_id":42}}"#.to_string())
            } else if first_line.contains("/botTEST/deleteMessage") {
                ("200 OK", r#"{"ok":true}"#.to_string())
            } else if first_line.starts_with("POST /api/webhooks/test ") {
                assert!(req.contains("<@123456789012345678>") && req.contains("129.150.1.2"));
                discord_called_srv.fetch_add(1, Ordering::SeqCst);
                ("204 No Content", String::new())
            } else {
                ("404 Not Found", r#"{"code":"NotFound","message":"unknown"}"#.to_string())
            };

            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            if discord_called_srv.load(Ordering::SeqCst) >= 1 {
                break;
            }
        }
    });

    let base = format!("http://{}", addr);
    let oci_cfg = OciConfig {
        user: "ocid1.user.oc1..test".into(),
        fingerprint: "aa:bb:cc:dd".into(),
        tenancy: "ocid1.tenancy.oc1..test".into(),
        region: "us-ashburn-1".into(),
        key_file: tmp_key.clone(),
    };
    let app_cfg = AppConfig {
        availability_domains: vec!["AbCd:US-ASHBURN-AD-1".into()],
        display_name: "OCI-Ampere-2x12".into(),
        compartment_id: oci_cfg.tenancy.clone(),
        subnet_id: "ocid1.subnet.oc1..test".into(),
        ssh_authorized_keys: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest".into(),
        image_id: Some("ocid1.image.oc1..test".into()),
        boot_volume_size_in_gbs: Some(50),
        boot_volume_id: None,
        bot_token: Some("TEST".into()),
        telegram_uid: Some("12345".into()),
        discord_webhook_url: Some(format!("{}/api/webhooks/test", base)),
        discord_mention: Some("<@123456789012345678>".into()),
        ocpus: 2,
        memory_in_gbs: 12,
        shape: "VM.Standard.A1.Flex".into(),
        minimum_time_interval: 1,
    };

    let client = OciClient::new(&oci_cfg, Some(base.clone()), Some(base.clone()))?;
    let tg = TelegramClient::new("TEST".into(), "12345".into(), Some(base));
    run_claimer(&client, &oci_cfg, &app_cfg, Some(&tg), false, 0)?;

    let _ = std::fs::remove_file(&tmp_key);
    let _ = srv.join();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if line.starts_with("VmRSS:") || line.starts_with("VmHWM:") {
                log_info(&format!("Self-test memory {}", line.trim()));
            }
        }
    }
    assert_eq!(discord_called.load(Ordering::SeqCst), 1, "Discord webhook was not called");
    log_info(&format!(
        "Self-test PASSED ({} launch attempts + Discord webhook verified)",
        launch_calls.load(Ordering::SeqCst)
    ));
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut env_path = PathBuf::from("./.env");
    let mut config_override: Option<PathBuf> = None;
    let mut mode = "run";

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--env" if i + 1 < args.len() => {
                env_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--config" if i + 1 < args.len() => {
                config_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--discover" => {
                mode = "discover";
                i += 1;
            }
            "--check" | "--dry-run" => {
                mode = "check";
                i += 1;
            }
            "--self-test" => {
                mode = "self-test";
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: oci-claimer [--env PATH] [--config PATH] [--discover | --check | --self-test]"
                );
                return;
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                process::exit(2);
            }
        }
    }

    let result = match mode {
        "self-test" => run_self_test(),
        "discover" => (|| {
            let (cfg_path, profile) = resolve_oci_config_path(&env_path, config_override.as_ref());
            let oci_cfg = load_oci_config(&cfg_path, &profile)?;
            let dotenv = parse_dotenv(&env_path).unwrap_or_default();
            let comp = dotenv
                .get("COMPARTMENT_ID")
                .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("xxxx"))
                .cloned()
                .unwrap_or_else(|| oci_cfg.tenancy.clone());
            let client = OciClient::new(&oci_cfg, None, None)?;
            run_discover(&client, &oci_cfg, &comp)
        })(),
        _ => (|| {
            let (cfg_path, profile) = resolve_oci_config_path(&env_path, config_override.as_ref());
            let oci_cfg = load_oci_config(&cfg_path, &profile)?;
            let app_cfg = load_app_config(&env_path, &oci_cfg.tenancy)?;
            let client = OciClient::new(&oci_cfg, None, None)?;
            let tg = match (&app_cfg.bot_token, &app_cfg.telegram_uid) {
                (Some(tok), Some(uid)) => Some(TelegramClient::new(tok.clone(), uid.clone(), None)),
                _ => None,
            };
            run_claimer(&client, &oci_cfg, &app_cfg, tg.as_ref(), mode == "check", 60)
        })(),
    };

    if let Err(e) = result {
        log_error(&e);
        process::exit(1);
    }
}
