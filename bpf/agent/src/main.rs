//! Exports selected cgroup syscall observations; these are not successful DTFS operations.
use aya::{
    maps::{Array, PerCpuArray},
    programs::TracePoint,
    Ebpf,
};
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let object = std::env::var("DTFS_BPF_OBJECT")?;
    let cgroup: u64 = std::env::var("DTFS_CGROUP_ID")?.parse()?;
    if cgroup == 0 {
        return Err("a specific nonzero cgroup id is required".into());
    }
    let mut bpf = Ebpf::load_file(object)?;
    let mut config =
        Array::<_, u64>::try_from(bpf.take_map("CGROUP").ok_or("missing CGROUP map")?)?;
    config.set(0, cgroup, 0)?;
    for (name, event) in [
        ("dtfs_read", "sys_enter_read"),
        ("dtfs_write", "sys_enter_write"),
        ("dtfs_fsync", "sys_enter_fsync"),
        ("dtfs_fdatasync", "sys_enter_fdatasync"),
    ] {
        let program: &mut TracePoint =
            bpf.program_mut(name).ok_or("missing program")?.try_into()?;
        program.load()?;
        program.attach("syscalls", event)?;
    }
    let counters =
        PerCpuArray::<_, u64>::try_from(bpf.take_map("COUNTERS").ok_or("missing COUNTERS map")?)?;
    let server = tiny_http::Server::http(
        std::env::var("DTFS_METRICS_LISTEN").unwrap_or_else(|_| "127.0.0.1:9109".into()),
    )?;
    for request in server.incoming_requests() {
        if request.url() != "/metrics" {
            let _ = request.respond(tiny_http::Response::empty(404));
            continue;
        }
        let mut text=String::from("# HELP dtfs_bpf_syscalls_total Observed syscall entries in selected cgroup, not DTFS success counts.\n# TYPE dtfs_bpf_syscalls_total counter\n");
        let mut failed = false;
        for (index, op) in ["read", "write", "fsync", "fdatasync"].iter().enumerate() {
            match counters.get(&(index as u32), 0) {
                Ok(values) => {
                    let total: u64 = values.iter().copied().sum();
                    text.push_str(&format!(
                        "dtfs_bpf_syscalls_total{{operation=\"{op}\"}} {total}\n"
                    ));
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            let _ = request.respond(tiny_http::Response::empty(503));
            continue;
        }
        let header = tiny_http::Header::from_bytes("Content-Type", "text/plain; version=0.0.4")
            .map_err(|_| "invalid header")?;
        let _ = request.respond(tiny_http::Response::from_string(text).with_header(header));
    }
    Ok(())
}
