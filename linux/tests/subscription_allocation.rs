use aerobox_for_linux::{
    engine::Service,
    model::{Store, Subscription, now},
};
use aerobox_test_support::measure::CountingAllocator;
use serde_json::json;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator::new();

#[test]
fn idle_refresh_ignores_node_payloads() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(Some(dir.path().into())).unwrap();
    store
        .update(|state| {
            for group in 0..10 {
                state.subscriptions.push(Subscription {
                    source: format!("https://example.invalid/{group}"),
                    updated: now(),
                    nodes: (0..500)
                        .map(|n| {
                            json!({
                                "type": "socks", "tag": format!("node-{n}"),
                                "server": "example.invalid", "server_port": 1080
                            })
                        })
                        .collect(),
                    ..Subscription::default()
                });
            }
            Ok(())
        })
        .unwrap();
    let service = Service::new(store);
    service.flush_window_geometry().unwrap();
    // Keep the process-wide allocator isolated from other test cases.
    let before = ALLOCATOR.snapshot();
    assert_eq!(service.update_due_subscriptions().unwrap(), 0);
    assert_eq!(ALLOCATOR.snapshot().allocations, before.allocations);
}
