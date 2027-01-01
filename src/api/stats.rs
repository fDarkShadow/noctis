//! Resource usage of the daemon process (`GET /stats`), read from `/proc` on Linux.

use serde::Serialize;

/// Counters of the whole process since it started, concurrent scans included: a client
/// measures one scan by reading them before and after it. `None` (JSON `null`) when the
/// platform does not provide the value.
#[derive(Serialize, Default)]
pub struct ProcessStats {
    /// User + system CPU time.
    pub cpu_seconds: Option<f64>,
    /// Resident memory now.
    pub memory_bytes: Option<u64>,
    /// Highest resident memory since the process started.
    pub peak_memory_bytes: Option<u64>,
    /// Bytes read from / written to storage (page cache hits are not counted).
    pub disk_read_bytes: Option<u64>,
    pub disk_write_bytes: Option<u64>,
    /// Bytes received / sent by the daemon's network namespace (a bridged container's own
    /// traffic, else the whole host's), loopback and container bridge ports excluded.
    pub net_rx_bytes: Option<u64>,
    pub net_tx_bytes: Option<u64>,
}

#[cfg(target_os = "linux")]
pub fn read() -> ProcessStats {
    let file = |path| std::fs::read_to_string(path).unwrap_or_default();
    let status = file("/proc/self/status");
    let io = file("/proc/self/io");
    let net = net_bytes(&file("/proc/self/net/dev"));
    // SAFETY: sysconf only reads a system constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    ProcessStats {
        cpu_seconds: cpu_ticks(&file("/proc/self/stat"))
            .filter(|_| ticks > 0)
            .map(|t| t as f64 / ticks as f64),
        memory_bytes: field(&status, "VmRSS:").map(|kib| kib * 1024),
        peak_memory_bytes: field(&status, "VmHWM:").map(|kib| kib * 1024),
        disk_read_bytes: field(&io, "read_bytes:"),
        disk_write_bytes: field(&io, "write_bytes:"),
        net_rx_bytes: net.map(|(rx, _)| rx),
        net_tx_bytes: net.map(|(_, tx)| tx),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn read() -> ProcessStats {
    ProcessStats::default()
}

/// First number of the `name:` line of `/proc/self/status` or `/proc/self/io`.
#[cfg(any(target_os = "linux", test))]
fn field(text: &str, name: &str) -> Option<u64> {
    let line = text.lines().find_map(|l| l.strip_prefix(name))?;
    line.split_whitespace().next()?.parse().ok()
}

/// `utime + stime` of `/proc/self/stat`. The command name (2nd field) may hold spaces
/// and parentheses, so fields are counted from its last `)`.
#[cfg(any(target_os = "linux", test))]
fn cpu_ticks(stat: &str) -> Option<u64> {
    let mut rest = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let utime: u64 = rest.next()?.parse().ok()?;
    let stime: u64 = rest.next()?.parse().ok()?;
    Some(utime + stime)
}

/// (received, sent) summed over `/proc/self/net/dev`, without loopback and the Docker /
/// libvirt bridges and veth pairs, which would count the same packet twice.
#[cfg(any(target_os = "linux", test))]
fn net_bytes(dev: &str) -> Option<(u64, u64)> {
    let mut total = None;
    for (name, counters) in dev.lines().filter_map(|l| l.split_once(':')) {
        let name = name.trim();
        let bridged = ["veth", "docker", "br-", "virbr"]
            .iter()
            .any(|prefix| name.starts_with(prefix));
        if name == "lo" || bridged {
            continue;
        }
        let values: Vec<u64> = counters
            .split_whitespace()
            .map_while(|v| v.parse().ok())
            .collect();
        if let (Some(rx), Some(tx)) = (values.first(), values.get(8)) {
            let sum = total.get_or_insert((0, 0));
            sum.0 += rx;
            sum.1 += tx;
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_files() {
        let status = "Name:\tnoctis\nVmHWM:\t  2048 kB\nVmRSS:\t  1024 kB\n";
        assert_eq!(field(status, "VmRSS:"), Some(1024));
        assert_eq!(field(status, "VmHWM:"), Some(2048));
        assert_eq!(field(status, "VmSwap:"), None);

        let stat = "7 (a b) c) S 1 7 7 0 -1 4194304 10 0 0 0 250 50 0 0 20 0 4 0";
        assert_eq!(cpu_ticks(stat), Some(300));

        let dev = "Inter-|   Receive |  Transmit\n face |bytes packets|bytes packets\n\
                   lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n\
                   eth0: 100 1 0 0 0 0 0 0 40 1 0 0 0 0 0 0\n\
                   eth1:5 1 0 0 0 0 0 0 2 1 0 0 0 0 0 0\n\
                   docker0: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n\
                   veth1a2b: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n";
        assert_eq!(net_bytes(dev), Some((105, 42)));
        assert_eq!(net_bytes(""), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_own_usage() {
        let stats = read();
        assert!(stats.cpu_seconds.is_some());
        assert!(stats.memory_bytes.is_some_and(|b| b > 0));
        assert!(stats.peak_memory_bytes >= stats.memory_bytes);
    }
}
