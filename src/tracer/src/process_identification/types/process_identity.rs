use tracer_ebpf::ebpf_trigger::ProcessStartTrigger;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ProcessIdentity {
    pub pid: usize,
    pub started_at: i64, // Nanoseconds since epoch
}

impl ProcessIdentity {
    pub fn new(pid: usize, started_at: i64) -> Self {
        Self { pid, started_at }
    }

    /// Create a ProcessIdentity from a ProcessStartTrigger, extracting the PID
    /// and converting started_at to nanoseconds since epoch.
    pub fn from_process(process: &ProcessStartTrigger) -> Self {
        let started_at = process
            .started_at
            .timestamp_nanos_opt()
            .unwrap_or_else(|| process.started_at.timestamp_millis().saturating_mul(1_000_000));

        Self {
            pid: process.pid,
            started_at,
        }
    }
}
