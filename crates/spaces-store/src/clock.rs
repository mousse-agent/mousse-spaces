//! The wall clock the store reads where no caller passes `now` (F3
//! suspension on every request). Tests may set it for their own thread.

/// Unix ms.
pub(crate) fn now() -> u64 {
    #[cfg(test)]
    if let Some(t) = FIXED.with(|c| c.get()) {
        return t;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
thread_local! {
    static FIXED: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Fix this thread's clock at `t` (Unix ms), or release it.
#[cfg(test)]
pub(crate) fn set(t: Option<u64>) {
    FIXED.with(|c| c.set(t));
}
