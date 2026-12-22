use super::{TlsClientFingerprint, TlsClientOptions};
use serde_json::json;

#[test]
fn native_profiles_are_only_chrome_and_firefox_and_round_trip_exactly() {
    for (name, profile) in [
        ("chrome", TlsClientFingerprint::Chrome),
        ("firefox", TlsClientFingerprint::Firefox),
    ] {
        let options: TlsClientOptions =
            serde_json::from_value(json!({"fingerprint":name})).unwrap();
        assert_eq!(options.fingerprint, Some(profile));
        assert_eq!(serde_json::to_value(options).unwrap()["fingerprint"], name);
    }
    for name in [
        "chrome133",
        "firefox120",
        "android11",
        "edge85",
        "qq11_1",
        "safari16",
        "ios14",
        "360_7_5",
        "random",
        "randomized",
    ] {
        assert!(
            serde_json::from_value::<TlsClientOptions>(json!({"fingerprint":name})).is_err(),
            "{name}"
        );
    }
    let ordinary: TlsClientOptions = serde_json::from_value(json!({})).unwrap();
    assert_eq!(ordinary.fingerprint, None);
}
