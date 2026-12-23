# Local HTTP/2 changes

This is h2 **0.4.20**, the version already present in the application lockfile,
from upstream commit `b0e890842ac16d3c76836fd4fcc06421acb15fa7`.
The upstream MIT license is retained; unused HPACK test fixtures were pruned to keep the repository compact.

`client::Builder::chromium_connect_mode(true)` selects the Naive CONNECT behavior:
literal non-Huffman `:method`, conditional Huffman strings, dynamic indexing,
explicit header order and Chromium's stream-priority fields. It is disabled by
default, so ordinary HTTP/gRPC transports retain the upstream path.

The default App regression entry is `android/scripts/ci/run-regression-tests.sh`,
relative to the AeroBox repository root. Run the h2 unit suite and Naive carrier
tests separately when changing those implementations. Independent reference instructions are in
`android/rust/tests/reference/naive-profile-peer/README.md`.
