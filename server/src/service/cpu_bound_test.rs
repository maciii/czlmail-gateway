#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{OFFLOAD_MIN, cpu_bound};

/// Large inputs leave the runtime thread; small ones stay on it.
#[tokio::test(flavor = "current_thread")]
async fn cpu_bound_offloads_large_inputs() {
    let here = std::thread::current().id();
    let small = cpu_bound(OFFLOAD_MIN - 1, || std::thread::current().id())
        .await
        .unwrap();
    assert_eq!(small, here, "small input hopped threads");
    let large = cpu_bound(OFFLOAD_MIN, || std::thread::current().id())
        .await
        .unwrap();
    assert_ne!(large, here, "large input ran on the runtime thread");
}

#[tokio::test]
async fn cpu_bound_reports_a_panic() {
    let res = cpu_bound(OFFLOAD_MIN, || -> u8 { panic!("boom") }).await;
    assert!(res.is_err_and(|e| e.is_panic()));
}
