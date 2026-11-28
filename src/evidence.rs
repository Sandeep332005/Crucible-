use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
pub struct OpMeta {
    pub op_id: String,
    pub url: String,
    pub method: String,
    pub status: u16,
    pub content_hash: String,
    pub size: usize,
    pub timestamp: String,
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub response_time_ms: f64,
}

fn crucible_dir(config_path: &str) -> PathBuf {
    Path::new(config_path)
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| {
            dirs::home_dir()
                .expect("cannot find home directory")
                .join(".crucible")
        })
}

pub fn init_session(config_path: &str) -> Result<String, Box<dyn std::error::Error>> {
    let base = crucible_dir(config_path);
    fs::create_dir_all(&base)?;

    let session_id = uuid::Uuid::new_v4().to_string()[..8].to_string();
    let session_dir = base.join("sessions").join(&session_id);
    fs::create_dir_all(session_dir.join("bodies"))?;
    fs::create_dir_all(session_dir.join("meta"))?;
    fs::create_dir_all(session_dir.join("findings"))?;

    fs::write(base.join("current_session"), &session_id)?;
    Ok(session_id)
}

pub fn current_session_dir(config_path: &str) -> PathBuf {
    let base = crucible_dir(config_path);
    let session_file = base.join("current_session");

    if let Ok(session_id) = fs::read_to_string(&session_file) {
        let session_id = session_id.trim();
        let dir = base.join("sessions").join(session_id);
        if dir.exists() {
            return dir;
        }
    }

    let session_id = uuid::Uuid::new_v4().to_string()[..8].to_string();
    let dir = base.join("sessions").join(&session_id);
    let _ = fs::create_dir_all(dir.join("bodies"));
    let _ = fs::create_dir_all(dir.join("meta"));
    let _ = fs::create_dir_all(dir.join("findings"));
    let _ = fs::write(base.join("current_session"), &session_id);
    dir
}

pub fn save_body(session_dir: &Path, op_id: &str, body: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let path = session_dir.join("bodies").join(format!("{op_id}.bin"));
    fs::write(path, body)?;
    Ok(())
}

pub fn save_meta(session_dir: &Path, meta: &OpMeta) -> Result<(), Box<dyn std::error::Error>> {
    let path = session_dir.join("meta").join(format!("{}.json", meta.op_id));
    let json = serde_json::to_string_pretty(meta)?;
    fs::write(path, json)?;
    Ok(())
}

fn validate_op_id(op_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let re = regex::Regex::new(r"^op_[a-f0-9]{8}$").unwrap();
    if !re.is_match(op_id) {
        return Err(format!(
            "Invalid op_id '{}': must match op_[8 hex chars]. Path traversal blocked.", op_id
        ).into());
    }
    Ok(())
}

pub fn load_meta(session_dir: &Path, op_id: &str) -> Result<OpMeta, Box<dyn std::error::Error>> {
    validate_op_id(op_id)?;
    let path = session_dir.join("meta").join(format!("{op_id}.json"));
    let data = fs::read_to_string(path)?;
    let meta: OpMeta = serde_json::from_str(&data)?;
    Ok(meta)
}

pub fn load_body(session_dir: &Path, op_id: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    validate_op_id(op_id)?;
    let path = session_dir.join("bodies").join(format!("{op_id}.bin"));
    let data = fs::read(path)?;
    Ok(data)
}

pub fn verify_session(
    session_dir: &Path,
    marker: Option<&str>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};

    let meta_dir = session_dir.join("meta");
    let mut metas: Vec<OpMeta> = Vec::new();
    let mut passed: u64 = 0;
    let mut failed: u64 = 0;
    let mut ops: Vec<serde_json::Value> = Vec::new();
    let mut marker_hits: Vec<serde_json::Value> = Vec::new();

    let mut entries: Vec<_> = fs::read_dir(&meta_dir)?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in &entries {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let data = fs::read_to_string(&path)?;
        let meta: OpMeta = serde_json::from_str(&data)?;

        let body = load_body(session_dir, &meta.op_id)?;

        let mut hasher = Sha256::new();
        hasher.update(&body);
        let computed_hash = hex::encode(hasher.finalize());

        let hash_ok = computed_hash == meta.content_hash;
        let size_ok = body.len() == meta.size;
        let integrity = hash_ok && size_ok;

        if integrity {
            passed += 1;
        } else {
            failed += 1;
        }

        let mut op = serde_json::json!({
            "op_id": meta.op_id,
            "hash_ok": hash_ok,
            "size_ok": size_ok,
            "size": body.len(),
        });

        if let Some(m) = marker {
            let body_str = String::from_utf8_lossy(&body);
            let count = body_str.matches(m).count();
            op["marker_present"] = serde_json::json!(count > 0);
            op["marker_count"] = serde_json::json!(count);
            if count > 0 {
                marker_hits.push(serde_json::json!({
                    "op_id": meta.op_id,
                    "url": meta.url,
                    "status": meta.status,
                    "count": count,
                }));
            }
        }

        ops.push(op);
        metas.push(meta);
    }

    metas.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    let timeline: Vec<serde_json::Value> = metas
        .iter()
        .enumerate()
        .map(|(i, m)| {
            serde_json::json!({
                "seq": i + 1,
                "timestamp": m.timestamp,
                "op_id": m.op_id,
                "method": m.method,
                "status": m.status,
                "url": m.url,
            })
        })
        .collect();

    let total_bytes: usize = metas.iter().map(|m| m.size).sum();
    let unique_urls: std::collections::HashSet<&str> =
        metas.iter().map(|m| m.url.as_str()).collect();

    let mut report = serde_json::json!({
        "session": session_dir.file_name().unwrap().to_str().unwrap(),
        "evidence_dir": session_dir.to_str().unwrap(),
        "integrity": {
            "total": passed + failed,
            "passed": passed,
            "failed": failed,
        },
        "summary": {
            "total_operations": metas.len(),
            "unique_urls": unique_urls.len(),
            "total_bytes": total_bytes,
        },
        "operations": ops,
        "timeline": timeline,
    });

    if marker.is_some() {
        report["marker_hits"] = serde_json::json!(marker_hits);
    }

    Ok(report)
}
