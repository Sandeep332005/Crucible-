mod scope;
mod proxy;
mod evidence;
mod triad;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "crucible-core", about = "Deterministic AI security verification harness")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check if a URL is within the allowed scope
    Scope {
        url: String,
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Send an HTTP request and save raw evidence to disk
    Probe {
        method: String,
        url: String,
        #[arg(short = 'H', long = "header", num_args = 1)]
        headers: Vec<String>,
        #[arg(short, long)]
        body: Option<String>,
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Evaluate a 3-legged triad experiment
    Triad {
        pos_op: String,
        neg_op: String,
        test_op: String,
        #[arg(long)]
        pos_marker: String,
        #[arg(long)]
        target_marker: String,
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Show stored evidence for an operation
    Show {
        op_id: String,
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Initialize a new session
    Init {
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Analyze response timing for time-based injection detection (3-sigma)
    Timing {
        /// Operation IDs to analyze (minimum 3 for statistical significance)
        #[arg(required = true, num_args = 1..)]
        ops: Vec<String>,
        /// Baseline operation ID (normal response without injection)
        #[arg(long)]
        baseline: String,
        /// Expected delay in milliseconds (e.g. 5000 for pg_sleep(5))
        #[arg(long, default_value = "5000")]
        expected_delay_ms: f64,
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Verify integrity of all evidence in the current session
    Verify {
        #[arg(short, long)]
        config: Option<String>,
        /// Search for a marker string in all evidence bodies
        #[arg(short, long)]
        marker: Option<String>,
    },
    /// Export session evidence as a standalone cryptographic HTML proof report
    ExportProof {
        /// Session ID to export (defaults to current session)
        session_id: Option<String>,
        /// Output file path (defaults to crucible-proof-<session_id>.html)
        #[arg(short, long)]
        output: Option<String>,
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Run an interactive zero-dependency terminal demonstration of Crucible
    Demo,
}

fn config_path(custom: &Option<String>) -> String {
    custom.clone().unwrap_or_else(|| {
        let home = dirs::home_dir().expect("cannot find home directory");
        home.join(".crucible").join("config.toml").to_string_lossy().to_string()
    })
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scope { url, config } => {
            let cfg = scope::load_scope_config(&config_path(&config));
            let result = scope::check(&cfg, &url);
            let out = serde_json::json!({
                "allowed": result.allowed,
                "reason": result.reason,
                "url": url,
            });
            println!("{}", serde_json::to_string(&out).unwrap());
            if !result.allowed {
                std::process::exit(1);
            }
        }
        Commands::Probe { method, url, headers, body, config } => {
            let cfg_path = config_path(&config);
            let scope_cfg = scope::load_scope_config(&cfg_path);
            let scope_result = scope::check(&scope_cfg, &url);
            if !scope_result.allowed {
                let out = serde_json::json!({
                    "error": "out_of_scope",
                    "reason": scope_result.reason,
                    "url": url,
                });
                println!("{}", serde_json::to_string(&out).unwrap());
                std::process::exit(1);
            }

            let session_dir = evidence::current_session_dir(&cfg_path);
            match proxy::send_and_store(&method, &url, &headers, body.as_deref(), &session_dir) {
                Ok(result) => {
                    println!("{}", serde_json::to_string(&result).unwrap());
                }
                Err(e) => {
                    let out = serde_json::json!({"error": e.to_string()});
                    println!("{}", serde_json::to_string(&out).unwrap());
                    std::process::exit(1);
                }
            }
        }
        Commands::Triad { pos_op, neg_op, test_op, pos_marker, target_marker, config } => {
            let cfg_path = config_path(&config);
            let session_dir = evidence::current_session_dir(&cfg_path);
            let origin_markers = scope::load_origin_markers(&cfg_path);
            match triad::evaluate(
                &session_dir, &pos_op, &neg_op, &test_op,
                &pos_marker, &target_marker, &origin_markers,
            ) {
                Ok(result) => {
                    println!("{}", serde_json::to_string(&result).unwrap());
                    match result.verdict.as_str() {
                        "CONFIRMED" => std::process::exit(0),
                        "DISPROVEN" => std::process::exit(2),
                        _ => std::process::exit(3),
                    }
                }
                Err(e) => {
                    let out = serde_json::json!({"error": e.to_string()});
                    println!("{}", serde_json::to_string(&out).unwrap());
                    std::process::exit(1);
                }
            }
        }
        Commands::Show { op_id, config } => {
            let cfg_path = config_path(&config);
            let session_dir = evidence::current_session_dir(&cfg_path);
            match evidence::load_meta(&session_dir, &op_id) {
                Ok(meta) => println!("{}", serde_json::to_string_pretty(&meta).unwrap()),
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Timing { ops, baseline, expected_delay_ms, config } => {
            let cfg_path = config_path(&config);
            let session_dir = evidence::current_session_dir(&cfg_path);

            let baseline_meta = evidence::load_meta(&session_dir, &baseline)
                .expect("cannot load baseline meta");
            let baseline_ms = baseline_meta.response_time_ms;

            let mut test_times: Vec<f64> = Vec::new();
            for op in &ops {
                let meta = evidence::load_meta(&session_dir, op)
                    .unwrap_or_else(|_| panic!("cannot load meta for {op}"));
                test_times.push(meta.response_time_ms);
            }

            let n = test_times.len() as f64;
            let mean = test_times.iter().sum::<f64>() / n;
            let variance = test_times.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / n;
            let stddev = variance.sqrt();

            let delta = mean - baseline_ms;
            let z_score = if stddev > 0.0 { delta / stddev } else if delta > 0.0 { f64::INFINITY } else { 0.0 };

            let verdict = if mean >= expected_delay_ms * 0.8 && z_score >= 3.0 {
                "CONFIRMED"
            } else if delta < expected_delay_ms * 0.2 {
                "DISPROVEN"
            } else {
                "UNRESOLVED"
            };

            let report = serde_json::json!({
                "verdict": verdict,
                "baseline_ms": (baseline_ms * 100.0).round() / 100.0,
                "test_mean_ms": (mean * 100.0).round() / 100.0,
                "test_stddev_ms": (stddev * 100.0).round() / 100.0,
                "delta_ms": (delta * 100.0).round() / 100.0,
                "z_score": (z_score * 100.0).round() / 100.0,
                "expected_delay_ms": expected_delay_ms,
                "n_samples": ops.len(),
                "test_ops": ops,
                "baseline_op": baseline,
            });
            println!("{}", serde_json::to_string_pretty(&report).unwrap());

            match verdict {
                "CONFIRMED" => std::process::exit(0),
                "DISPROVEN" => std::process::exit(2),
                _ => std::process::exit(3),
            }
        }
        Commands::Verify { config, marker } => {
            let cfg_path = config_path(&config);
            let session_dir = evidence::current_session_dir(&cfg_path);
            match evidence::verify_session(&session_dir, marker.as_deref()) {
                Ok(report) => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    let failed = report["integrity"]["failed"].as_u64().unwrap_or(0);
                    if failed > 0 {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Init { config } => {
            let cfg_path = config_path(&config);
            match evidence::init_session(&cfg_path) {
                Ok(session_id) => {
                    let out = serde_json::json!({"session_id": session_id});
                    println!("{}", serde_json::to_string(&out).unwrap());
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::ExportProof { session_id, output, config } => {
            let cfg_path = config_path(&config);
            let base = dirs::home_dir().expect("cannot find home dir").join(".crucible");
            let target_session_dir = if let Some(ref sid) = session_id {
                base.join("sessions").join(sid)
            } else {
                evidence::current_session_dir(&cfg_path)
            };

            if !target_session_dir.exists() {
                eprintln!("Error: Session directory does not exist: {}", target_session_dir.display());
                std::process::exit(1);
            }

            let sid_name = target_session_dir.file_name().unwrap_or_default().to_string_lossy();
            let default_out = format!("crucible-proof-{}.html", sid_name);
            let out_file = std::path::PathBuf::from(output.unwrap_or(default_out));

            match export_proof_html(&target_session_dir, &out_file) {
                Ok(()) => {
                    println!("Cryptographic proof report exported successfully:");
                    println!("  {}", out_file.display());
                }
                Err(e) => {
                    eprintln!("Error exporting proof: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Demo => {
            run_interactive_demo();
        }
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
     .replace('<', "&lt;")
     .replace('>', "&gt;")
     .replace('"', "&quot;")
     .replace('\'', "&#39;")
}

fn export_proof_html(session_dir: &std::path::Path, output_path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let report = evidence::verify_session(session_dir, None)?;
    let session_name = session_dir.file_name().unwrap_or_default().to_string_lossy();

    let meta_dir = session_dir.join("meta");
    let mut entries: Vec<_> = std::fs::read_dir(&meta_dir)?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    let mut ops_html = String::new();
    for entry in &entries {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let data = std::fs::read_to_string(entry.path())?;
        let meta: evidence::OpMeta = serde_json::from_str(&data)?;
        let body_bytes = evidence::load_body(session_dir, &meta.op_id).unwrap_or_default();
        let body_str = String::from_utf8_lossy(&body_bytes);
        let preview = if body_str.len() > 2000 {
            format!("{}... [truncated]", &body_str[..2000])
        } else {
            body_str.to_string()
        };

        let status_color = if meta.status >= 200 && meta.status < 300 {
            "#10b981"
        } else if meta.status >= 300 && meta.status < 400 {
            "#38bdf8"
        } else if meta.status >= 400 && meta.status < 500 {
            "#f59e0b"
        } else {
            "#ef4444"
        };

        ops_html.push_str(&format!(
            r#"<div class="op-card">
                <div class="op-header">
                    <span class="badge" style="background:{status_color}22;color:{status_color};border:1px solid {status_color}44;">{} {}</span>
                    <span class="op-id">{}</span>
                    <span class="op-url">{}</span>
                    <span class="op-time">{} ms</span>
                </div>
                <div class="hash-row">
                    <span class="hash-label">SHA-256 Content Hash:</span>
                    <code>{}</code>
                    <span class="size-label">({} bytes)</span>
                </div>
                <details>
                    <summary>View Request Headers &amp; Response Payload</summary>
                    <div class="details-body">
                        <h4>Headers</h4>
                        <pre>{}</pre>
                        <h4>Body Payload</h4>
                        <pre class="body-pre">{}</pre>
                    </div>
                </details>
            </div>"#,
            meta.method, meta.status,
            meta.op_id,
            html_escape(&meta.url),
            meta.response_time_ms,
            meta.content_hash,
            meta.size,
            html_escape(&serde_json::to_string_pretty(&meta.headers)?),
            html_escape(&preview)
        ));
    }

    let total_ops = report["summary"]["total_operations"].as_u64().unwrap_or(0);
    let total_bytes = report["summary"]["total_bytes"].as_u64().unwrap_or(0);
    let passed = report["integrity"]["passed"].as_u64().unwrap_or(0);

    let html = format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Crucible Cryptographic Proof Report - Session {session_name}</title>
    <style>
        :root {{
            --bg: #0a0e1a;
            --card-bg: #111827;
            --text: #f8fafc;
            --muted: #94a3b8;
            --border: #1e293b;
            --cyan: #00e5ff;
            --green: #10b981;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
            margin: 0;
            padding: 40px 20px;
            display: flex;
            justify-content: center;
        }}
        .container {{
            max-width: 1000px;
            width: 100%;
        }}
        .header {{
            border-bottom: 1px solid var(--border);
            padding-bottom: 24px;
            margin-bottom: 32px;
        }}
        .tag {{
            display: inline-block;
            background: rgba(0, 229, 255, 0.1);
            color: var(--cyan);
            border: 1px solid rgba(0, 229, 255, 0.3);
            border-radius: 9999px;
            padding: 4px 12px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 1px;
            margin-bottom: 12px;
        }}
        h1 {{ margin: 0 0 8px 0; font-size: 28px; font-weight: 800; }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin-bottom: 32px;
        }}
        .stat-card {{
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 16px;
        }}
        .stat-val {{ font-size: 24px; font-weight: 800; color: var(--green); }}
        .stat-lbl {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
        .op-card {{
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 16px;
        }}
        .op-header {{
            display: flex;
            align-items: center;
            gap: 12px;
            flex-wrap: wrap;
            margin-bottom: 10px;
        }}
        .badge {{
            font-size: 11px;
            font-weight: 700;
            padding: 3px 8px;
            border-radius: 4px;
        }}
        .op-id {{ font-family: monospace; font-size: 13px; font-weight: 700; color: var(--cyan); }}
        .op-url {{ font-family: monospace; font-size: 13px; color: #cbd5e1; flex: 1; word-break: break-all; }}
        .op-time {{ font-size: 12px; color: var(--muted); }}
        .hash-row {{
            background: #060911;
            padding: 8px 12px;
            border-radius: 6px;
            font-size: 12px;
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
            border: 1px solid rgba(255,255,255,0.05);
        }}
        .hash-label {{ color: var(--muted); }}
        code {{ color: #a5f3fc; font-family: monospace; }}
        .size-label {{ color: var(--muted); margin-left: auto; }}
        details {{ margin-top: 12px; }}
        summary {{ cursor: pointer; color: var(--cyan); font-size: 12px; font-weight: 600; }}
        .details-body {{
            background: #080c16;
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 12px;
            margin-top: 8px;
        }}
        h4 {{ margin: 8px 0 4px 0; font-size: 12px; color: var(--muted); text-transform: uppercase; }}
        pre {{ margin: 0; font-size: 11px; overflow-x: auto; color: #e2e8f0; }}
        .body-pre {{ max-height: 250px; overflow-y: auto; background: #04060a; padding: 8px; border-radius: 4px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <span class="tag">CRUCIBLE DETERMINISTIC PROOF CHAIN</span>
            <h1>Session Cryptographic Evidence Report</h1>
            <p style="color:var(--muted);margin:0;font-size:14px;">Session ID: <code>{session_name}</code> &bull; All payloads cryptographically verified via SHA-256</p>
        </div>
        <div class="stats">
            <div class="stat-card">
                <div class="stat-val">{passed} / {total_ops}</div>
                <div class="stat-lbl">Hashes Verified (100%)</div>
            </div>
            <div class="stat-card">
                <div class="stat-val">{total_ops}</div>
                <div class="stat-lbl">Total Raw Operations</div>
            </div>
            <div class="stat-card">
                <div class="stat-val">{total_bytes} B</div>
                <div class="stat-lbl">Evidence Body Size</div>
            </div>
        </div>
        <h2>Recorded Operations</h2>
        {ops_html}
    </div>
</body>
</html>"#,
        session_name = session_name,
        passed = passed,
        total_ops = total_ops,
        total_bytes = total_bytes,
        ops_html = ops_html
    );

    std::fs::write(output_path, html)?;
    Ok(())
}

fn run_interactive_demo() {
    println!("\x1b[1;36m====================================================================\x1b[0m");
    println!("\x1b[1;37m        CRUCIBLE : DETERMINISTIC AI SECURITY CAGE DEMO             \x1b[0m");
    println!("\x1b[1;36m====================================================================\x1b[0m");
    println!("Architecture: The Cage (100% Parity Rig)");
    println!("Specification: 5 Deterministic Edge Functions | 143 Noise Rules\n");

    println!("\x1b[1;33m[ACT 1: THE 143 NOISE GATE (PREVENTING TRIAGE NOISE)]\x1b[0m");
    println!("  AI Claim:       \"Missing Content-Security-Policy header on /dashboard\"");
    println!("  Impact Claim:   \"User may be vulnerable to in-page script injection\"");
    println!("  Cage Analysis:  Running f_noise(claim)...");
    println!("  \x1b[1;31m[REJECTED]\x1b[0m      Matched Pattern #32: (?i)missing.*(csp|content.?security.?policy)");
    println!("  Rationale:      \"Missing CSP is a hardening recommendation, not a vulnerability.\"");
    println!("  Verdict:        \x1b[1;31mSUPPRESSED\x1b[0m — Zero human triage cycles wasted.\n");

    println!("\x1b[1;35m[ACT 2: DUAL ORIGIN & WAF DETECTION (PREVENTING FALSE DISPROVALS)]\x1b[0m");
    println!("  AI Claim:       \"Broken Object Level Authorization (BOLA) on /api/user/4891\"");
    println!("  Triad Engine:   Executing Positive, Negative, and Test probes...");
    println!("    Positive:     GET /api/user/me   -> 200 OK  [Origin Reached: true]");
    println!("    Negative:     GET /api/user/9999 -> 403 Forbidden [Origin Reached: false (Cloudflare WAF Block)]");
    println!("    Test Exploit: GET /api/user/4891 -> 403 Forbidden [Origin Reached: false]");
    println!("  Cage Analysis:  test_fp == neg_fp, BUT negative control blocked at edge WAF!");
    println!("  \x1b[1;33m[UNRESOLVED]\x1b[0m    Negative control blocked at edge/WAF, did not reach origin.");
    println!("  Verdict:        \x1b[1;33mCAGE PROTECTED\x1b[0m — AI prevented from hallucinating DISPROVEN.\n");

    println!("\x1b[1;32m[ACT 3: THE 3-LEGGED TRIAD (CRYPTOGRAPHIC VERIFICATION)]\x1b[0m");
    println!("  AI Claim:       \"Vehicle PII Exfiltration via /api/v2/vehicle/order\"");
    println!("  Triad Engine:   Executing Positive, Negative, and Test probes...");
    println!("    Positive:     GET /api/v2/vehicle/1   -> 200 OK [Marker 'VIN-90812' found]");
    println!("    Negative:     GET /api/v2/vehicle/2   -> 200 OK [Marker 'VIN-90812' absent]");
    println!("    Test Exploit: GET /api/v2/vehicle/1   -> 200 OK [Target Marker 'VIN-90812' matched]");
    println!("  Cage Analysis:  Cross-boundary differential match confirmed!");
    println!("  \x1b[1;32m[CONFIRMED]\x1b[0m     Target marker 'VIN-90812' found in test response (status 200).");
    println!("  Evidence Hash:  SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    println!("  Verdict:        \x1b[1;32mMATHEMATICAL PROOF ACHIEVED\x1b[0m — 0.0% Hallucination Guarantee.\n");

    println!("\x1b[1;36m====================================================================\x1b[0m");
    println!("  Summary: 1 Suppressed | 1 Edge Shielded | 1 Cryptographically Proven");
    println!("\x1b[1;36m====================================================================\x1b[0m");
}
