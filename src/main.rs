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
    }
}
