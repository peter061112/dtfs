//! `dtfs-csi-operator` — DTFS CSI driver operator.
//!
//! Subcommands:
//! - `version` — print the embedded package version (UC-030 A2).
//! - `render --config <F> --out <D>` — render the CSI stack manifests.
//! - `validate --dir <D>` — re-validate previously rendered manifests.
//! - `run --mode controller|node --config <F>` — supervise the configured
//!   controller/node child processes (PID 1 of the operator container). In
//!   `.csidata` mode, node mode additionally supervises the inline
//!   provisioner (`provision` below).
//! - `provision --config <F>` — inline `.csidata` provisioner: watch
//!   StorageClass/PVC, create PVs on this node, clean up deleted PVs.
//!
//! Exit codes: `0` success / normal stop, `1` operation or supervision
//! failure (including a forced stop on a second SIGTERM/SIGINT), `2` usage
//! or configuration error.
mod csidata;
mod dtfs_rpc;
mod k8s;
mod provisioner;
mod render;

use render::{parse_config, validate_rendered, write_rendered, Config, ProcessConfig};
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Sliding window over which restarts of one process are counted.
const RESTART_WINDOW: Duration = Duration::from_secs(60);
/// Maximum restarts per process per [`RESTART_WINDOW`]; exhausting it stops
/// the whole run with a failure exit.
const MAX_RESTARTS: usize = 5;
/// Bounded exponential backoff before a restart: base × 2^(n-1), capped.
const BACKOFF_BASE: Duration = Duration::from_millis(100);
const BACKOFF_CAP: Duration = Duration::from_secs(1);
/// Grace period between SIGTERM and the assert-then-KILL fallback. Re-armed
/// after every escalation attempt while children still run.
const GRACE_PERIOD: Duration = Duration::from_secs(10);
/// Delay between TERM-ing a crashed child's leftover process group and
/// KILL-ing whatever is left of it.
const SWEEP_DELAY: Duration = Duration::from_secs(2);
/// How often orphaned zombies reparented to us are reaped.
const REAP_INTERVAL: Duration = Duration::from_secs(2);

const EXIT_OK: i32 = 0;
const EXIT_FAIL: i32 = 1;
const EXIT_USAGE: i32 = 2;

const USAGE: &str = "usage:
  dtfs-csi-operator version
  dtfs-csi-operator render --config <FILE> --out <DIR>
  dtfs-csi-operator validate --dir <DIR>
  dtfs-csi-operator run --mode controller|node --config <FILE>
  dtfs-csi-operator provision --config <FILE>";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match dispatch(&args[1..]) {
        Ok(code) => code,
        Err(err) => match err {
            CmdError::Usage(msg) => {
                eprintln!("dtfs-csi-operator: {msg}");
                eprintln!("{USAGE}");
                EXIT_USAGE
            }
            CmdError::Fail(msg) => {
                eprintln!("dtfs-csi-operator: {msg}");
                EXIT_FAIL
            }
        },
    };
    std::process::exit(code);
}

/// Command failure: `Usage` is a bad invocation or config (exit 2),
/// `Fail` is an operation/supervision failure (exit 1).
enum CmdError {
    Usage(String),
    Fail(String),
}

#[derive(Debug, PartialEq)]
enum Cmd {
    Version,
    Render { config: PathBuf, out: PathBuf },
    Validate { dir: PathBuf },
    Run { mode: String, config: PathBuf },
    Provision { config: PathBuf },
}

fn dispatch(args: &[String]) -> Result<i32, CmdError> {
    let cmd = parse_args(args).map_err(CmdError::Usage)?;
    match cmd {
        Cmd::Version => Ok(cmd_version()),
        Cmd::Render { config, out } => cmd_render(&config, &out),
        Cmd::Validate { dir } => cmd_validate(&dir),
        Cmd::Run { mode, config } => cmd_run(&mode, &config),
        Cmd::Provision { config } => cmd_provision(&config),
    }
}

fn parse_args(args: &[String]) -> Result<Cmd, String> {
    let (head, rest) = args.split_first().ok_or("missing subcommand")?;
    match head.as_str() {
        "version" => {
            if !rest.is_empty() {
                return Err("version takes no arguments".into());
            }
            Ok(Cmd::Version)
        }
        "render" => {
            let [config, out] = take_flags(rest, ["--config", "--out"])?;
            Ok(Cmd::Render {
                config: PathBuf::from(config),
                out: PathBuf::from(out),
            })
        }
        "validate" => {
            let [dir] = take_flags(rest, ["--dir"])?;
            Ok(Cmd::Validate {
                dir: PathBuf::from(dir),
            })
        }
        "run" => {
            let [mode, config] = take_flags(rest, ["--mode", "--config"])?;
            if mode != "controller" && mode != "node" {
                return Err(format!(
                    "--mode must be controller or node, got {mode}"
                ));
            }
            Ok(Cmd::Run {
                mode,
                config: PathBuf::from(config),
            })
        }
        "provision" => {
            let [config] = take_flags(rest, ["--config"])?;
            Ok(Cmd::Provision {
                config: PathBuf::from(config),
            })
        }
        other => Err(format!("unknown subcommand {other}")),
    }
}

/// Parse `--flag value` pairs; every name in `names` must appear exactly once
/// and no other flag may be present.
fn take_flags<const N: usize>(
    args: &[String],
    names: [&str; N],
) -> Result<[String; N], String> {
    if args.len() % 2 != 0 {
        return Err(format!("expected --flag value pairs, got {args:?}"));
    }
    let mut values: [Option<String>; N] = std::array::from_fn(|_| None);
    for chunk in args.chunks(2) {
        let (flag, value) = (&chunk[0], &chunk[1]);
        let idx = names
            .iter()
            .position(|n| n == flag)
            .ok_or_else(|| format!("unknown flag {flag}"))?;
        if values[idx].is_some() {
            return Err(format!("duplicate flag {flag}"));
        }
        values[idx] = Some(value.clone());
    }
    let collected: Vec<String> = values
        .into_iter()
        .zip(names)
        .map(|(v, n)| v.ok_or_else(|| format!("missing {n}")))
        .collect::<Result<_, _>>()?;
    collected
        .try_into()
        .map_err(|_| "flag arity mismatch".to_string())
}

fn version_line() -> String {
    format!("dtfs-csi-operator {}", env!("CARGO_PKG_VERSION"))
}

fn cmd_version() -> i32 {
    println!("{}", version_line());
    EXIT_OK
}

fn cmd_render(config: &Path, out: &Path) -> Result<i32, CmdError> {
    let config = parse_config(config).map_err(CmdError::Usage)?;
    // Validate the in-memory manifests (mode invariants, pinned images, SC
    // shape) before anything is written, so a bad config cannot leave a
    // partially usable output directory behind.
    let rendered = render::render(&config).map_err(CmdError::Usage)?;
    render::validate_render_values(&rendered).map_err(CmdError::Fail)?;
    let written = write_rendered(&config, out).map_err(CmdError::Fail)?;
    for path in &written {
        println!("{}", path.display());
    }
    println!("rendered {} files into {}", written.len(), out.display());
    Ok(EXIT_OK)
}

fn cmd_validate(dir: &Path) -> Result<i32, CmdError> {
    let report = validate_rendered(dir).map_err(CmdError::Fail)?;
    println!("{report}");
    Ok(EXIT_OK)
}

fn select_procs(config: &Config, mode: &str) -> Result<Vec<ProcessConfig>, String> {
    match mode {
        "controller" => Ok(config.controller_processes.clone()),
        "node" => Ok(config.node_processes.clone()),
        other => Err(format!("unknown mode {other}")),
    }
}

/// Process list for a run mode. `.csidata` node mode also supervises the
/// inline provisioner (the operator re-executes itself in `provision` mode),
/// so restart budget and SIGTERM handling stay in one supervisor and no extra
/// Pods are created.
fn supervised_processes(
    config: &Config,
    mode: &str,
    config_path: &Path,
) -> Result<Vec<ProcessConfig>, String> {
    let mut procs = select_procs(config, mode)?;
    if mode == "node"
        && config.csidata.enabled
        && !procs.iter().any(|p| p.name == "dtfs-provisioner")
    {
        let exe = std::env::current_exe().map_err(|e| format!("current executable: {e}"))?;
        let mut env = BTreeMap::new();
        if let Some(profiles) = config_bind_profiles(config) {
            env.insert("DTFS_CSI_BIND_PROFILES".into(), profiles);
        }
        procs.push(ProcessConfig {
            name: "dtfs-provisioner".into(),
            argv: vec![
                exe.to_string_lossy().into_owned(),
                "provision".into(),
                "--config".into(),
                config_path.to_string_lossy().into_owned(),
            ],
            env,
            restart_on_clean_exit: true,
        });
    }
    Ok(procs)
}

fn config_bind_profiles(config: &Config) -> Option<String> {
    config
        .node_processes
        .iter()
        .find_map(|p| p.env.get("DTFS_CSI_BIND_PROFILES"))
        .filter(|value| !value.is_empty())
        .cloned()
}

fn cmd_run(mode: &str, config_path: &Path) -> Result<i32, CmdError> {
    let config = parse_config(config_path).map_err(CmdError::Usage)?;
    let procs = supervised_processes(&config, mode, config_path).map_err(CmdError::Usage)?;
    if procs.is_empty() {
        return Err(CmdError::Usage(format!(
            "no {mode}_processes configured in {}",
            config_path.display()
        )));
    }
    for p in &procs {
        if !Path::new(&p.argv[0]).exists() {
            return Err(CmdError::Usage(format!(
                "process {}: binary not found: {}",
                p.name, p.argv[0]
            )));
        }
    }
    eprintln!("dtfs-csi-operator: supervising {} {mode} process(es)", procs.len());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CmdError::Fail(format!("runtime: {e}")))?;
    rt.block_on(async {
        let (shutdown, force) = signal_futures();
        supervise(procs, shutdown, force, GRACE_PERIOD).await
    })
    .map_err(CmdError::Fail)
}

/// Inline `.csidata` provisioner process. Runs as a supervised child of
/// `run --mode node` when `csidata.enabled`; needs the downward-API node name
/// (`DTFS_NODE_ID`), the projected service-account token and the DTFS server
/// token file.
fn cmd_provision(config_path: &Path) -> Result<i32, CmdError> {
    let config = parse_config(config_path).map_err(CmdError::Usage)?;
    if !config.csidata.enabled {
        return Err(CmdError::Usage(
            "provision requires csidata.enabled in the config".into(),
        ));
    }
    let node = std::env::var("DTFS_NODE_ID").map_err(|_| {
        CmdError::Usage("DTFS_NODE_ID is required (downward API spec.nodeName)".into())
    })?;
    if node.is_empty() || node.len() > 256 {
        return Err(CmdError::Usage("invalid DTFS_NODE_ID".into()));
    }
    let dtfs = dtfs_rpc::HttpDtfsRpc::new(
        config.server_endpoint.clone(),
        PathBuf::from(&config.token_file),
    )
    .map_err(CmdError::Fail)?;
    let kube = k8s::Client::in_cluster().map_err(CmdError::Fail)?;
    let bind_profiles_raw = std::env::var("DTFS_CSI_BIND_PROFILES")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| config_bind_profiles(&config));
    let bind_profiles = match bind_profiles_raw {
        Some(raw) => csidata::parse_bind_profiles(&raw).map_err(CmdError::Usage)?,
        None => BTreeMap::new(),
    };
    let mut runtime = provisioner::Provisioner::new(
        node,
        config.namespace.clone(),
        PathBuf::from(&config.csi_state_dir),
        kube,
        std::sync::Arc::new(dtfs),
        Box::new(provisioner::OsByteSource),
    )
    .with_default_driver(config.csidata.driver.clone())
    .with_bind_profiles(bind_profiles);
    if config.csidata.server_mode == "fs" {
        // Kernel stack: no HTTP control plane; operate on the hostPath base
        // mount. The base must live inside the single kernel DTFS mount.
        let base = PathBuf::from(format!("{}/.csidata", config.csidata.host_path));
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| CmdError::Fail(format!("read mountinfo: {e}")))?;
        if !provisioner::mountinfo_covers_dtfs(&mountinfo, &base) {
            return Err(CmdError::Fail(format!(
                "csidata fs backend base {} is not covered by a dtfs mount",
                base.display()
            )));
        }
        runtime = runtime.with_fs_backend(base);
    }
    eprintln!(
        "dtfs-csi-operator: inline csidata provisioner ({}) polling every {}s",
        match config.csidata.server_mode.as_str() {
            "fs" => "fs",
            _ => "rpc",
        },
        provisioner::DEFAULT_INTERVAL.as_secs()
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CmdError::Fail(format!("runtime: {e}")))?;
    rt.block_on(async {
        let (shutdown, _force) = signal_futures();
        provisioner::Provisioner::run(&mut runtime, provisioner::DEFAULT_INTERVAL, shutdown)
            .await
    })
    .map_err(CmdError::Fail)?;
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------
// Supervision
// ---------------------------------------------------------------------------

enum Ev {
    /// A supervised child exited (or a spawn attempt failed; `pid: None`
    /// then). `code` is `None` for a signal death.
    Exited {
        idx: usize,
        pid: Option<u32>,
        code: Option<i32>,
    },
    /// A backoff delay elapsed; the process may be respawned.
    Respawn { idx: usize },
    /// The post-TERM grace period elapsed without all children exiting.
    GraceExpired,
    /// The leftover process group of a dead child is due its KILL sweep.
    GroupSweep { pgid: u32 },
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Running,
    /// Exited abnormally; waiting out the backoff before a respawn.
    Respawning,
    Done,
}

struct Rec {
    spec: ProcessConfig,
    /// Expected private path: argv[0] of the configured process. Every
    /// TERM/KILL is preceded by a `ps` assertion that the live command line
    /// still sits under this path.
    expected: String,
    pid: Option<u32>,
    /// Restart instants inside the sliding window, per process.
    restarts: Vec<Instant>,
    state: State,
}

/// Child environment = the operator's own environment overlaid with the
/// process-specific `env` map (config wins on collision).
fn merged_env(extra: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    for (k, v) in extra {
        env.insert(k.clone(), v.clone());
    }
    env
}

/// Spawn one supervised process in its own process group (pgid = its pid) and
/// watch it; exits are reported over `tx`.
fn spawn_watch(
    spec: &ProcessConfig,
    idx: usize,
    tx: mpsc::Sender<Ev>,
) -> Result<u32, String> {
    let mut cmd = tokio::process::Command::new(&spec.argv[0]);
    cmd.args(&spec.argv[1..]);
    cmd.envs(merged_env(&spec.env));
    cmd.kill_on_drop(true);
    {
        use std::os::unix::process::CommandExt;
        cmd.as_std_mut().process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {} ({}): {e}", spec.name, spec.argv[0]))?;
    let pid = child
        .id()
        .ok_or_else(|| format!("spawn {}: no pid", spec.name))?;
    SPAWNED_PIDS.lock().unwrap().insert(pid);
    tokio::spawn(async move {
        let code = match child.wait().await {
            Ok(st) => st.code(),
            Err(_) => Some(-1),
        };
        SPAWNED_PIDS.lock().unwrap().remove(&pid);
        let _ = tx
            .send(Ev::Exited {
                idx,
                pid: Some(pid),
                code,
            })
            .await;
    });
    Ok(pid)
}

fn try_spawn(recs: &mut [Rec], idx: usize, tx: &mpsc::Sender<Ev>) {
    let spec = recs[idx].spec.clone();
    match spawn_watch(&spec, idx, tx.clone()) {
        Ok(pid) => {
            eprintln!("dtfs-csi-operator: started {} (pid {pid})", spec.name);
            recs[idx].pid = Some(pid);
            recs[idx].state = State::Running;
        }
        Err(e) => {
            eprintln!("dtfs-csi-operator: {e}");
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = tx
                    .send(Ev::Exited {
                        idx,
                        pid: None,
                        code: Some(-1),
                    })
                    .await;
            });
            recs[idx].state = State::Respawning;
        }
    }
}

// ---------------------------------------------------------------------------
// Processes, groups, and the identity assertions
// ---------------------------------------------------------------------------

/// `ps -p <pid> -o command=` — the recorded command line of `pid`.
fn cmdline_of(pid: u32) -> Result<String, String> {
    let out = std::process::Command::new(ps_bin())
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
        .map_err(|e| format!("ps: {e}"))?;
    if !out.status.success() {
        return Err(format!("ps -p {pid} exited {}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The live command line must sit exactly under the expected private path
/// (full match or followed by an argument separator).
fn cmdline_matches(expected: &str, cmdline: &str) -> bool {
    match cmdline.trim().strip_prefix(expected) {
        Some(rest) => rest.is_empty() || rest.starts_with(' '),
        None => false,
    }
}

/// Live (non-zombie) members of a process group: (pid, command line).
fn group_members(pgid: u32) -> Vec<(u32, String)> {
    let out = match std::process::Command::new(ps_bin())
        .args(["-eo", "pid=,pgid=,stat=,command="])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut members = Vec::new();
    for line in text.lines() {
        let mut parts = line.trim().splitn(4, ' ');
        let (Some(pid), Some(gid), Some(stat), Some(cmd)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if stat.starts_with('Z') {
            continue;
        }
        if gid.trim().parse::<u32>() == Ok(pgid) {
            if let Ok(pid) = pid.trim().parse::<u32>() {
                members.push((pid, cmd.trim().to_owned()));
            }
        }
    }
    members
}

/// Children of ours that are zombies (stat `Z`), for the minimal reaper.
fn zombie_children() -> Vec<u32> {
    let me = std::process::id();
    let out = match std::process::Command::new(ps_bin())
        .args(["-eo", "pid=,ppid=,stat="])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.trim().split_whitespace();
        let (Some(pid), Some(ppid), Some(stat)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if ppid == me.to_string() && stat.starts_with('Z') {
            if let Ok(pid) = pid.parse::<u32>() {
                out.push(pid);
            }
        }
    }
    out
}

/// Reap exactly one zombie child by pid; tolerates ECHILD ("no such child")
/// and any other waitpid error as "nothing to do".
fn reap_pid(pid: u32) -> bool {
    let r = unsafe { libc::waitpid(pid as i32, std::ptr::null_mut(), libc::WNOHANG) };
    r > 0
}

/// Pids spawned by supervision (registered at spawn, cleared once their
/// watcher has waited them): their exit status belongs to that watcher, so
/// the shared reaper must never touch them. Tests register their own
/// children here for the same reason.
static SPAWNED_PIDS: std::sync::Mutex<std::collections::BTreeSet<u32>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Minimal reaper for orphans reparented to the operator (PID 1 in the
/// container). Anything on SPAWNED_PIDS is left to its own waiter.
fn reap_orphan_zombies() -> usize {
    let mut n = 0;
    for pid in zombie_children() {
        if SPAWNED_PIDS.lock().unwrap().contains(&pid) {
            continue;
        }
        if reap_pid(pid) {
            n += 1;
            eprintln!("dtfs-csi-operator: reaped orphan zombie {pid}");
        }
    }
    n
}

fn tool_bin(candidates: &'static [&'static str]) -> &'static str {
    for c in candidates {
        if Path::new(c).exists() {
            return c;
        }
    }
    candidates[0]
}

fn kill_bin() -> &'static str {
    tool_bin(&["/bin/kill", "/usr/bin/kill"])
}

fn ps_bin() -> &'static str {
    tool_bin(&["/bin/ps", "/usr/bin/ps"])
}

/// Send a signal to a whole process group (`kill -<sig> -- -<pgid>`), never
/// by name or pattern. A missing group ("no such process") is tolerated.
fn signal_group(pgid: u32, sig: &str) -> Result<(), String> {
    let st = std::process::Command::new(kill_bin())
        .arg(format!("-{sig}"))
        .arg("--")
        .arg(format!("-{pgid}"))
        .status()
        .map_err(|e| format!("kill: {e}"))?;
    if !st.success() {
        return Err(format!("kill -{sig} -- -{pgid} exited {st}"));
    }
    Ok(())
}

/// TERM whatever is left of a dead child's attested process group, then
/// schedule the KILL sweep. Returns whether a sweep timer was scheduled.
fn schedule_sweep(
    pgid: u32,
    tx: &mpsc::Sender<Ev>,
    pending: &mut HashSet<u32>,
) -> bool {
    let members = group_members(pgid);
    if members.is_empty() {
        return false;
    }
    eprintln!(
        "dtfs-csi-operator: group {pgid} still has {} leftover member(s) {:?}; sweeping",
        members.len(),
        members
    );
    if let Err(e) = signal_group(pgid, "TERM") {
        eprintln!("dtfs-csi-operator: {e}");
    }
    pending.insert(pgid);
    let tx = tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(SWEEP_DELAY).await;
        let _ = tx.send(Ev::GroupSweep { pgid }).await;
    });
    true
}

// ---------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------

/// First signal future resolves on the first SIGTERM/SIGINT (graceful stop),
/// the second on any subsequent one (forced stop).
fn signal_futures() -> (impl Future<Output = ()>, impl Future<Output = ()>) {
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (force_tx, force_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term =
            signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut int =
            signal(SignalKind::interrupt()).expect("install SIGINT handler");
        let mut stop_tx = Some(stop_tx);
        let mut force_tx = Some(force_tx);
        loop {
            tokio::select! {
                _ = term.recv() => eprintln!("dtfs-csi-operator: SIGTERM"),
                _ = int.recv() => eprintln!("dtfs-csi-operator: SIGINT"),
            }
            if let Some(tx) = stop_tx.take() {
                let _ = tx.send(());
            } else if let Some(tx) = force_tx.take() {
                eprintln!("dtfs-csi-operator: second signal — forcing exit");
                let _ = tx.send(());
            } else {
                eprintln!("dtfs-csi-operator: further signal — hard exit");
                std::process::exit(EXIT_FAIL);
            }
        }
    });
    (
        async {
            let _ = stop_rx.await;
        },
        async {
            let _ = force_rx.await;
        },
    )
}

/// TERM every live child — each only after asserting its live command line
/// sits under the expected private path — arm the grace timer, and flush any
/// pending group sweeps with KILL.
fn begin_stop(
    recs: &mut [Rec],
    tx: &mpsc::Sender<Ev>,
    grace: Duration,
    pending_sweeps: &mut HashSet<u32>,
) {
    for r in recs.iter_mut() {
        match r.state {
            State::Running => {
                let Some(pid) = r.pid else { continue };
                match cmdline_of(pid) {
                    Ok(cmd) if cmdline_matches(&r.expected, &cmd) => {
                        eprintln!(
                            "dtfs-csi-operator: stopping {} (pid {pid}): kill -TERM -- -{pid}",
                            r.spec.name
                        );
                        if let Err(e) = signal_group(pid, "TERM") {
                            eprintln!("dtfs-csi-operator: {e}");
                        }
                    }
                    Ok(cmd) => eprintln!(
                        "dtfs-csi-operator: refusing to TERM pid {pid}: command line {cmd:?} is not under {:?}; waiting for natural exit",
                        r.expected
                    ),
                    Err(e) => eprintln!(
                        "dtfs-csi-operator: refusing to TERM pid {pid}: cannot read command line ({e}); waiting for natural exit"
                    ),
                }
            }
            State::Respawning => {
                eprintln!(
                    "dtfs-csi-operator: cancelling pending restart of {}",
                    r.spec.name
                );
                r.state = State::Done;
            }
            State::Done => {}
        }
    }
    for pgid in pending_sweeps.drain() {
        if let Err(e) = signal_group(pgid, "KILL") {
            eprintln!("dtfs-csi-operator: {e}");
        }
    }
    arm_grace_timer(tx, grace);
}

fn arm_grace_timer(tx: &mpsc::Sender<Ev>, grace: Duration) {
    let tx = tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(grace).await;
        let _ = tx.send(Ev::GraceExpired).await;
    });
}

/// Forced stop on the second signal: assert-then-KILL every live group and
/// flush sweeps, without waiting for exits.
fn force_stop(recs: &mut [Rec], pending_sweeps: &mut HashSet<u32>) {
    for r in recs.iter_mut() {
        if r.state != State::Running {
            continue;
        }
        let Some(pid) = r.pid else { continue };
        match cmdline_of(pid) {
            Ok(cmd) if cmdline_matches(&r.expected, &cmd) => {
                eprintln!(
                    "dtfs-csi-operator: force-stopping {} (pid {pid}): kill -KILL -- -{pid}",
                    r.spec.name
                );
                if let Err(e) = signal_group(pid, "KILL") {
                    eprintln!("dtfs-csi-operator: {e}");
                }
            }
            Ok(cmd) => eprintln!(
                "dtfs-csi-operator: refusing to force-kill pid {pid}: command line {cmd:?} is not under {:?}",
                r.expected
            ),
            Err(e) => eprintln!(
                "dtfs-csi-operator: refusing to force-kill pid {pid}: cannot read command line ({e})"
            ),
        }
    }
    for pgid in pending_sweeps.drain() {
        if let Err(e) = signal_group(pgid, "KILL") {
            eprintln!("dtfs-csi-operator: {e}");
        }
    }
}

/// Supervise `procs` until every one is finished. `shutdown` resolves when a
/// graceful stop should begin, `force` on a second stop request; the KILL
/// fallback fires after `grace` and re-arms while children still run.
/// Returns the process exit code (0 normal stop, 1 supervision failure or
/// forced stop).
async fn supervise<F, G>(
    procs: Vec<ProcessConfig>,
    shutdown: F,
    force: G,
    grace: Duration,
) -> Result<i32, String>
where
    F: Future<Output = ()>,
    G: Future<Output = ()>,
{
    let (tx, mut rx) = mpsc::channel::<Ev>(128);
    let mut recs: Vec<Rec> = procs
        .into_iter()
        .map(|spec| {
            let expected = spec.argv[0].clone();
            Rec {
                spec,
                expected,
                pid: None,
                restarts: Vec::new(),
                state: State::Respawning,
            }
        })
        .collect();
    for idx in 0..recs.len() {
        try_spawn(&mut recs, idx, &tx);
    }

    tokio::pin!(shutdown);
    tokio::pin!(force);
    let mut tick = tokio::time::interval(REAP_INTERVAL);
    let mut stopping = false;
    let mut failed = false;
    let mut pending_sweeps: HashSet<u32> = HashSet::new();
    loop {
        if recs.iter().all(|r| r.state == State::Done) && pending_sweeps.is_empty() {
            break;
        }
        let ev = tokio::select! {
            _ = &mut shutdown, if !stopping => {
                eprintln!("dtfs-csi-operator: shutdown requested");
                stopping = true;
                begin_stop(&mut recs, &tx, grace, &mut pending_sweeps);
                continue;
            }
            _ = &mut force => {
                eprintln!("dtfs-csi-operator: forced exit");
                force_stop(&mut recs, &mut pending_sweeps);
                reap_orphan_zombies();
                return Ok(EXIT_FAIL);
            }
            _ = tick.tick() => {
                reap_orphan_zombies();
                continue;
            }
            ev = rx.recv() => match ev {
                Some(ev) => ev,
                None => return Err("event channel closed".into()),
            },
        };
        match ev {
            Ev::Exited { idx, pid, code } => {
                if let Some(pgid) = pid {
                    schedule_sweep(pgid, &tx, &mut pending_sweeps);
                }
                if recs[idx].pid != pid {
                    // Late event from an already-replaced spawn; its group
                    // was swept above, nothing else to do.
                    continue;
                }
                if recs[idx].state == State::Done {
                    continue;
                }
                let name = recs[idx].spec.name.clone();
                recs[idx].pid = None;
                if stopping {
                    recs[idx].state = State::Done;
                    if code.map_or(false, |c| c != 0) {
                        failed = true;
                        eprintln!(
                            "dtfs-csi-operator: {name} crashed during shutdown (exit {code:?}); stop not counted clean"
                        );
                    } else {
                        eprintln!("dtfs-csi-operator: {name} exited during shutdown");
                    }
                } else if code == Some(0) && !recs[idx].spec.restart_on_clean_exit {
                    recs[idx].state = State::Done;
                    eprintln!("dtfs-csi-operator: {name} exited cleanly");
                } else {
                    let now = Instant::now();
                    recs[idx]
                        .restarts
                        .retain(|t| now.duration_since(*t) < RESTART_WINDOW);
                    if recs[idx].restarts.len() >= MAX_RESTARTS {
                        eprintln!(
                            "dtfs-csi-operator: {name} exceeded {MAX_RESTARTS} restarts within {RESTART_WINDOW:?}; stopping run"
                        );
                        failed = true;
                        stopping = true;
                        recs[idx].state = State::Done;
                        begin_stop(&mut recs, &tx, grace, &mut pending_sweeps);
                    } else {
                        recs[idx].restarts.push(now);
                        let n = recs[idx].restarts.len();
                        let delay = BACKOFF_BASE
                            .saturating_mul(1u32 << (n - 1).min(20))
                            .min(BACKOFF_CAP);
                        if code == Some(0) {
                            eprintln!(
                                "dtfs-csi-operator: {name} exited cleanly but restart_on_clean_exit is set; restart {n}/{MAX_RESTARTS} in {delay:?}"
                            );
                        } else {
                            eprintln!(
                                "dtfs-csi-operator: {name} exited abnormally (exit {code:?}); restart {n}/{MAX_RESTARTS} in {delay:?}"
                            );
                        }
                        recs[idx].state = State::Respawning;
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = tx.send(Ev::Respawn { idx }).await;
                        });
                    }
                }
            }
            Ev::Respawn { idx } => {
                if recs[idx].state != State::Respawning {
                    continue;
                }
                if stopping {
                    recs[idx].state = State::Done;
                    continue;
                }
                try_spawn(&mut recs, idx, &tx);
            }
            Ev::GraceExpired => {
                if !stopping {
                    continue;
                }
                let mut still_running = false;
                for idx in 0..recs.len() {
                    if recs[idx].state != State::Running {
                        continue;
                    }
                    let Some(pid) = recs[idx].pid else { continue };
                    still_running = true;
                    let expected = &recs[idx].expected;
                    let name = recs[idx].spec.name.clone();
                    match cmdline_of(pid) {
                        Ok(cmd) if cmdline_matches(expected, &cmd) => {
                            eprintln!(
                                "dtfs-csi-operator: {name} (pid {pid}) ignored TERM; kill -KILL -- -{pid} after assert"
                            );
                            if let Err(e) = signal_group(pid, "KILL") {
                                eprintln!("dtfs-csi-operator: {e}");
                            }
                        }
                        Ok(cmd) => eprintln!(
                            "dtfs-csi-operator: refusing to kill pid {pid}: command line {cmd:?} is not under {expected:?}; waiting for natural exit"
                        ),
                        Err(e) => eprintln!(
                            "dtfs-csi-operator: refusing to kill pid {pid}: cannot read command line ({e}); waiting for natural exit"
                        ),
                    }
                }
                if still_running {
                    // Re-arm: retry the escalation after another grace period.
                    arm_grace_timer(&tx, grace);
                }
            }
            Ev::GroupSweep { pgid } => {
                pending_sweeps.remove(&pgid);
                eprintln!("dtfs-csi-operator: KILL sweep of leftover group {pgid}");
                if let Err(e) = signal_group(pgid, "KILL") {
                    eprintln!("dtfs-csi-operator: {e}");
                }
            }
        }
    }
    reap_orphan_zombies();
    Ok(if failed { EXIT_FAIL } else { EXIT_OK })
}

// ---------------------------------------------------------------------------
// Tests: absolute-path fake processes only (no real DTFS component).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn abs_bin(name: &str) -> String {
        for dir in ["/bin", "/usr/bin"] {
            let p = format!("{dir}/{name}");
            if Path::new(&p).exists() {
                return p;
            }
        }
        panic!("fixture binary {name} not found under /bin or /usr/bin");
    }

    fn proc(name: &str, argv: Vec<String>) -> ProcessConfig {
        ProcessConfig {
            name: name.into(),
            argv,
            env: BTreeMap::new(),
            restart_on_clean_exit: false,
        }
    }

    fn proc_restart(name: &str, argv: Vec<String>) -> ProcessConfig {
        ProcessConfig {
            name: name.into(),
            argv,
            env: BTreeMap::new(),
            restart_on_clean_exit: true,
        }
    }

    #[tokio::test]
    async fn clean_exit_is_restarted_when_configured() {
        let procs = vec![proc_restart("daemon", vec![abs_bin("true")])];
        let out = tokio::time::timeout(
            Duration::from_secs(30),
            supervise(procs, never(), never(), GRACE_PERIOD),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_FAIL, "restart budget must stop the run");
    }

    #[tokio::test]
    async fn clean_exit_during_shutdown_stays_clean() {
        let procs = vec![proc_restart("daemon", vec![abs_bin("sleep"), "60".into()])];
        let out = tokio::time::timeout(
            Duration::from_secs(20),
            supervise(procs, after(200), never(), GRACE_PERIOD),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_OK);
    }

    /// Shutdown future that never resolves.
    fn never() -> std::future::Pending<()> {
        std::future::pending()
    }

    /// Shutdown future that resolves after `ms`.
    fn after(ms: u64) -> impl Future<Output = ()> {
        async move { tokio::time::sleep(Duration::from_millis(ms)).await }
    }

    /// True once no process with this exact argument line is alive (polls up
    /// to 3s for late signal delivery).
    fn no_such_process(arg_line: &str) -> bool {
        for _ in 0..30 {
            let out = std::process::Command::new(ps_bin())
                .args(["-eo", "args="])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            if !text.lines().any(|l| l.trim() == arg_line) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn fixture_json() -> String {
        format!(
            r#"{{
                "namespace": "dtfs",
                "driver_name": "{driver}",
                "csi_operator_image": "registry.example.com/dtfs/dtfs-csi-operator@sha256:{digest}",
                "csi_socket": "/csi/csi.sock",
                "csi_state_dir": "/var/lib/dtfs/csi",
                "server_endpoint": "http://dtfs-server:7900",
                "token_file": "/var/run/dtfs/token",
                "controller_processes": [{{"name": "dtfs-csi", "argv": ["/opt/dtfs/bin/dtfs-csi"]}}],
                "node_processes": [
                    {{
                        "name": "dtfs-csi",
                        "argv": ["/opt/dtfs/bin/dtfs-csi"],
                        "env": {{
                            "DTFS_CSI_SOCKET": "/csi/csi.sock",
                            "DTFS_CSI_STATE": "/var/lib/dtfs/csi/registry.json",
                            "DTFS_ENDPOINT": "http://dtfs-server:7900",
                            "DTFS_TOKEN_FILE": "/var/run/dtfs/token",
                            "DTFS_CLIENT_BINARY": "/opt/dtfs/bin/dtfs",
                            "DTFS_KERNEL_SERVER": "127.0.0.1:7901",
                            "DTFS_KERNEL_GUARD_BINARY": "/opt/dtfs/kernel/preflight.py",
                            "DTFS_CSI_HOST_BASE": "/srv/dtfs/.csidata"
                        }}
                    }}
                ]
            }}"#,
            driver = render::DRIVER_NAME,
            digest = "ab".repeat(32),
        )
    }

    #[test]
    fn parse_args_contract() {
        assert_eq!(parse_args(&["version".into()]).unwrap(), Cmd::Version);
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["bogus".into()]).is_err());
        assert!(parse_args(&["version".into(), "x".into()]).is_err());
        assert!(parse_args(&[
            "run".into(),
            "--mode".into(),
            "sidecar".into(),
            "--config".into(),
            "x".into()
        ])
        .is_err());
        assert!(parse_args(&["render".into(), "--config".into(), "c".into()]).is_err());
        assert!(parse_args(&[
            "render".into(),
            "--config".into(),
            "c".into(),
            "--config".into(),
            "d".into()
        ])
        .is_err());
        assert_eq!(
            parse_args(&[
                "render".into(),
                "--config".into(),
                "c.json".into(),
                "--out".into(),
                "d".into()
            ])
            .unwrap(),
            Cmd::Render {
                config: PathBuf::from("c.json"),
                out: PathBuf::from("d"),
            }
        );
        assert_eq!(
            parse_args(&[
                "run".into(),
                "--mode".into(),
                "node".into(),
                "--config".into(),
                "c.json".into()
            ])
            .unwrap(),
            Cmd::Run {
                mode: "node".into(),
                config: PathBuf::from("c.json"),
            }
        );
        assert_eq!(
            parse_args(&["provision".into(), "--config".into(), "c.json".into()]).unwrap(),
            Cmd::Provision {
                config: PathBuf::from("c.json"),
            }
        );
        assert!(parse_args(&["provision".into()]).is_err());
    }

    #[test]
    fn select_procs_picks_mode_list() {
        let config = render::parse_config_str(&fixture_json()).unwrap();
        assert_eq!(select_procs(&config, "controller").unwrap().len(), 1);
        assert_eq!(select_procs(&config, "node").unwrap().len(), 1);
        assert!(select_procs(&config, "sidecar").is_err());
    }

    #[test]
    fn csidata_node_mode_appends_the_inline_provisioner_once() {
        let mut config = render::parse_config_str(&fixture_json()).unwrap();
        let path = Path::new("/etc/dtfs/csi-operator.json");
        let legacy = supervised_processes(&config, "node", path).unwrap();
        assert_eq!(legacy.len(), 1);
        config.csidata.enabled = true;
        let csidata = supervised_processes(&config, "node", path).unwrap();
        assert_eq!(csidata.len(), 2);
        let provisioner = &csidata[1];
        assert_eq!(provisioner.name, "dtfs-provisioner");
        assert_eq!(provisioner.argv[1], "provision");
        assert_eq!(provisioner.argv[3], "/etc/dtfs/csi-operator.json");
        // Controller mode never supervises the node provisioner.
        assert!(supervised_processes(&config, "controller", path)
            .unwrap()
            .iter()
            .all(|p| p.name != "dtfs-provisioner"));
        // DTFS_CSI_BIND_PROFILES on the node dtfs-csi process is forwarded to
        // the inline provisioner so both components share the same profile map.
        config.node_processes[0].env.insert(
            "DTFS_CSI_BIND_PROFILES".into(),
            "ephemeral=/srv/dtfs/.csidata,bos=/srv/dtfs-bos/.csidata".into(),
        );
        let with_profiles = supervised_processes(&config, "node", path).unwrap();
        assert_eq!(
            with_profiles[1]
                .env
                .get("DTFS_CSI_BIND_PROFILES")
                .map(String::as_str),
            Some("ephemeral=/srv/dtfs/.csidata,bos=/srv/dtfs-bos/.csidata")
        );
    }

    #[test]
    fn cmdline_match_requires_exact_path_boundary() {
        assert!(cmdline_matches("/usr/bin/sleep", "/usr/bin/sleep 60"));
        assert!(cmdline_matches("/usr/bin/sleep", "  /usr/bin/sleep  "));
        assert!(!cmdline_matches("/usr/bin/sleep", "/usr/bin/sleepwalk"));
        assert!(!cmdline_matches("/usr/bin/sleep", "sleep 60"));
        assert!(!cmdline_matches("/usr/bin/sleep", ""));
    }

    #[test]
    fn merged_env_overrides_process_environment() {
        let mut extra = BTreeMap::new();
        extra.insert("PATH".into(), "/dtfs/bin".into());
        extra.insert("DTFS_TEST_ONLY".into(), "1".into());
        let env = merged_env(&extra);
        assert_eq!(env["PATH"], "/dtfs/bin");
        assert_eq!(env["DTFS_TEST_ONLY"], "1");
    }

    #[test]
    fn reap_pid_reaps_dead_child_and_tolerates_echild() {
        let mut guard = SPAWNED_PIDS.lock().unwrap();
        let child = std::process::Command::new(abs_bin("true")).spawn().unwrap();
        let pid = child.id();
        guard.insert(pid);
        drop(guard);
        let mut zombied = false;
        for _ in 0..20 {
            if zombie_children().contains(&pid) {
                zombied = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(zombied, "unwaited child should show as a zombie");
        // The shared reaper must not steal a registered pid's exit status...
        let _ = reap_orphan_zombies();
        assert!(
            zombie_children().contains(&pid),
            "registered pid must be left to its owner"
        );
        // ...but the owner's targeted reap must take it, and only once.
        assert!(reap_pid(pid), "the zombie must be reaped");
        SPAWNED_PIDS.lock().unwrap().remove(&pid);
        assert!(!reap_pid(pid), "a second reap must tolerate ECHILD");
        drop(child);
    }

    #[tokio::test]
    async fn run_exits_zero_when_all_children_exit_cleanly() {
        let procs = vec![
            proc("t1", vec![abs_bin("true")]),
            proc("t2", vec![abs_bin("true")]),
        ];
        let out = tokio::time::timeout(
            Duration::from_secs(15),
            supervise(procs, never(), never(), GRACE_PERIOD),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_OK);
    }

    #[tokio::test]
    async fn run_exits_one_after_restart_budget_exhausted() {
        let procs = vec![proc("flapper", vec![abs_bin("false")])];
        let out = tokio::time::timeout(
            Duration::from_secs(60),
            supervise(procs, never(), never(), GRACE_PERIOD),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_FAIL);
    }

    #[tokio::test]
    async fn shutdown_signal_stops_children_gracefully() {
        let procs = vec![proc("sleeper", vec![abs_bin("sleep"), "60".into()])];
        let start = Instant::now();
        let out = tokio::time::timeout(
            Duration::from_secs(20),
            supervise(procs, after(300), never(), GRACE_PERIOD),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_OK);
        let el = start.elapsed();
        assert!(
            el < Duration::from_secs(10),
            "TERM must stop the child well before the 10s grace: {el:?}"
        );
    }

    #[tokio::test]
    async fn group_kill_reaches_grandchildren_after_grace() {
        // bash ignores SIGTERM and would linger ~4711s with a forked sleep in
        // its process group; the assert-then-KILL fallback must take down the
        // whole group. The trailing no-op defeats bash's exec-optimization of
        // the last script command, keeping bash as the live command line.
        let procs = vec![proc(
            "stubborn",
            vec![
                abs_bin("bash"),
                "-c".into(),
                "trap '' TERM; sleep 4711; :".into(),
            ],
        )];
        let start = Instant::now();
        let out = tokio::time::timeout(
            Duration::from_secs(20),
            supervise(procs, after(150), never(), Duration::from_millis(300)),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_OK);
        let el = start.elapsed();
        assert!(el >= Duration::from_millis(300), "must wait out the grace: {el:?}");
        assert!(el < Duration::from_secs(5), "KILL fallback must engage after grace: {el:?}");
        assert!(
            no_such_process("sleep 4711"),
            "the grandchild must die with the group"
        );
    }

    #[tokio::test]
    async fn kill_fallback_refuses_commandline_mismatch() {
        // bash ignores SIGTERM then execs sleep(1): the pid survives with a
        // command line that no longer sits under argv[0], so the fallback must
        // refuse to kill and run must wait for the child's natural exit (~3s).
        let procs = vec![proc(
            "drifter",
            vec![
                abs_bin("bash"),
                "-c".into(),
                "trap '' TERM; exec sleep 3".into(),
            ],
        )];
        let start = Instant::now();
        let out = tokio::time::timeout(
            Duration::from_secs(30),
            supervise(procs, after(150), never(), Duration::from_millis(300)),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_OK);
        let el = start.elapsed();
        assert!(
            el >= Duration::from_secs(2),
            "refused kill must not stop the child early: exited after {el:?}"
        );
    }

    #[tokio::test]
    async fn term_refused_on_cmdline_mismatch() {
        // bash execs sleep(1) without ignoring TERM: the drifted command line
        // means the stop must not TERM it either — a TERM would kill it in
        // ~0.3s, so survival past 2s proves the pre-TERM assert refused.
        let procs = vec![proc(
            "drifter-term",
            vec![abs_bin("bash"), "-c".into(), "exec sleep 3".into()],
        )];
        let start = Instant::now();
        let out = tokio::time::timeout(
            Duration::from_secs(30),
            supervise(procs, after(150), never(), Duration::from_millis(300)),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_OK);
        let el = start.elapsed();
        assert!(
            el >= Duration::from_secs(2),
            "refused TERM must not stop the child early: exited after {el:?}"
        );
    }

    #[tokio::test]
    async fn crash_during_shutdown_is_not_clean() {
        // Child ignores TERM and crashes on its own (exit 3) inside the
        // shutdown window: the stop must not be counted clean.
        let procs = vec![proc(
            "crasher",
            vec![
                abs_bin("bash"),
                "-c".into(),
                "trap '' TERM; sleep 1; exit 3".into(),
            ],
        )];
        let out = tokio::time::timeout(
            Duration::from_secs(20),
            supervise(procs, after(150), never(), Duration::from_secs(10)),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_FAIL);
    }

    #[tokio::test]
    async fn second_signal_forces_exit() {
        // Child ignores TERM entirely; after the graceful stop request a
        // second (force) stop must KILL the group and exit 1 promptly,
        // without waiting out the 10s grace.
        let procs = vec![proc(
            "immortal",
            vec![
                abs_bin("bash"),
                "-c".into(),
                "trap '' TERM; sleep 4712; :".into(),
            ],
        )];
        let start = Instant::now();
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            supervise(procs, after(150), after(400), Duration::from_secs(10)),
        )
        .await
        .expect("supervise hung")
        .expect("supervise errored");
        assert_eq!(out, EXIT_FAIL);
        let el = start.elapsed();
        assert!(
            el < Duration::from_secs(3),
            "forced exit must not wait for the grace period: {el:?}"
        );
    }
}
