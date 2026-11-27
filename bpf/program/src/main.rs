#![no_std]
#![no_main]
use aya_ebpf::{
    helpers::bpf_get_current_cgroup_id,
    macros::{map, tracepoint},
    maps::{Array, PerCpuArray},
    programs::TracePointContext,
};
// Bounded maps: exactly one selected cgroup and four counters per CPU.
#[map]
static CGROUP: Array<u64> = Array::with_max_entries(1, 0);
#[map]
static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);
fn count(slot: u32) {
    let configured = unsafe { CGROUP.get(0) };
    if let Some(cgroup) = configured {
        if *cgroup == 0 || *cgroup != unsafe { bpf_get_current_cgroup_id() } {
            return;
        }
        if let Some(counter) = COUNTERS.get_ptr_mut(slot) {
            unsafe {
                *counter = (*counter).wrapping_add(1);
            }
        }
    }
}
#[tracepoint]
pub fn dtfs_read(_ctx: TracePointContext) -> u32 {
    count(0);
    0
}
#[tracepoint]
pub fn dtfs_write(_ctx: TracePointContext) -> u32 {
    count(1);
    0
}
#[tracepoint]
pub fn dtfs_fsync(_ctx: TracePointContext) -> u32 {
    count(2);
    0
}
#[tracepoint]
pub fn dtfs_fdatasync(_ctx: TracePointContext) -> u32 {
    count(3);
    0
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
