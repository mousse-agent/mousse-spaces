//! How many threads a server has.
//!
//! Connections share the workers, which never wait for the store. Each store
//! operation has a thread of its own for as long as it takes, and one that
//! waits for a disk or a locked file needs no processor. So there are more of
//! those than processors, and a few Groups that stall leave some for the rest.
//!
//! Neither costs much while unused: a store thread starts when it is needed
//! and ends after ten idle seconds, and a worker without work sleeps.
use std::io;

/// Workers and, at most, store threads for this many processors.
///
/// A small host has two workers, so that one that is busy doesn't stop the
/// other connections, and few store threads: with many of them on one
/// processor, a quiet Group waits longer behind busy ones. The upper bounds
/// are for large hosts: each running store operation may have a Group's file
/// and its two sidecars open.
fn threads(cpus: usize) -> (usize, usize) {
    (cpus.clamp(2, 16), cpus.saturating_mul(2).clamp(4, 64))
}

/// What `mousse-spaces serve` runs on when it may use `cpus` processors.
pub fn runtime(cpus: usize) -> io::Result<tokio::runtime::Runtime> {
    let (workers, store) = threads(cpus);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(store)
        .enable_all()
        .build()
}

#[cfg(test)]
mod tests {
    use super::threads;

    #[test]
    fn threads_follow_the_processors_within_bounds() {
        for (cpus, expected) in [
            (0, (2, 4)),
            (1, (2, 4)),
            (2, (2, 4)),
            (4, (4, 8)),
            (24, (16, 48)),
            (32, (16, 64)),
            (usize::MAX, (16, 64)),
        ] {
            assert_eq!(threads(cpus), expected, "{cpus} processors");
        }
    }
}
