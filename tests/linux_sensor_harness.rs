//! Non-Windows audit harness.
//!
//! Sensors that need WMI, the registry, or IP Helper return their stub findings.
//! This checks that every pillar still routes into a snapshot and that the score stays bounded.
//!
//! **CRTX-BUG-01 (channel backpressure deadlock):**
//! `CortexEngine::run_audit` sends progress updates on the bounded `progress_tx`
//! channel.  If nobody drains the receiver, the channel fills up (capacity 32,
//! but 18 sensors × ≥2 sends each = 36+ messages) and `send().await` blocks
//! forever inside the engine, stalling the entire audit.  The fix is to spawn a
//! dedicated drain task before calling `run_audit`, identical to the internal
//! `test_run_audit` in `src/engine.rs`.

use tokio::sync::mpsc;

#[tokio::test]
async fn linux_audit_routes_pillars_without_panic() {
    // Use a larger buffer, but the drain task is what truly prevents deadlock.
    let (tx, mut rx) = mpsc::channel::<cortex::models::ProgressUpdate>(128);

    // Drain progress updates concurrently so the bounded channel never stalls.
    let drain_handle = tokio::spawn(async move {
        let mut count = 0u32;
        while let Some(update) = rx.recv().await {
            assert!(
                (0.0..=1.0).contains(&update.percentage),
                "Progress percentage {:.4} out of bounds",
                update.percentage
            );
            assert!(
                !update.message.is_empty(),
                "Progress message must not be empty"
            );
            count += 1;
        }
        count
    });

    let snapshot = cortex::engine::CortexEngine::run_audit(tx).await;

    // The sender is moved into run_audit and dropped when it returns,
    // so the drain task will see the channel close and finish.
    let progress_count = drain_handle.await.expect("Progress drain task panicked");

    assert!(
        progress_count > 0,
        "Engine must emit at least one progress update"
    );
    assert!(
        !snapshot.vitals_summary.is_empty(),
        "Vitals pillar must produce output"
    );
    assert!(
        !snapshot.watchers_summary.is_empty(),
        "Watchers pillar must produce output"
    );
    assert!(
        !snapshot.armor_summary.is_empty(),
        "Armor pillar must produce output"
    );
    assert!(
        !snapshot.surface_summary.is_empty(),
        "Surface pillar must produce output"
    );
    assert!(
        (0.0..=1.0).contains(&snapshot.confidence_score),
        "Confidence score {:.4} out of bounds",
        snapshot.confidence_score
    );
}
