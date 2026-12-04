These captured Gecko datagrams are shared with
`linux/tests/network/fixtures/tuic-peer/gecko-vectors/vectors.json`.
The Linux fixture's generator runs SagerNet sing-quic revision `7e0a5869a5f4`
and verifies each sample with that independent implementation before export.

The vectors cover short headers, padded long headers, fragments exceeding the
padding target, and empty intermediate fragments. Android's lightweight socket
tests decode them in reverse order without Go, network downloads, or the full
TLS engine. Regeneration instructions and the original generator remain in the
Linux fixture directory.
