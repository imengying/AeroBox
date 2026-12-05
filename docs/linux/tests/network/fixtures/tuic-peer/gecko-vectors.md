> 源码目录：[linux/tests/network/fixtures/tuic-peer/gecko-vectors](../../../../../../linux/tests/network/fixtures/tuic-peer/gecko-vectors)。文中的构建命令和源码相对路径以该目录为准。

# Independent Gecko wire vectors

`vectors.json` was captured from SagerNet's `NewGeckoConn` using the exact
`sing-quic` revision pinned by the parent `tuic-peer/go.mod`. The generator feeds
each capture back through that independent implementation before exporting it.
The Rust unit test then decodes the captured datagrams in reverse order. It does
not invoke Go or download dependencies.

The samples cover short QUIC headers, padded long headers, fragments exceeding
the configured padding target, and empty intermediate fragments. Random salts,
padding and fragment counts mean regeneration changes the captured bytes.

To regenerate, run from this directory with the parent fixture's dependencies
already cached:

```sh
scratch=$(mktemp -d)
upstream=$(go list -m -f '{{.Dir}}' github.com/sagernet/sing-quic)
for name in gecko salamander; do
    sed 's/^package hysteria2$/package main/' "$upstream/hysteria2/$name.go" > "$scratch/$name.go"
done
cp main.go "$scratch/main.go"
CGO_ENABLED=0 GOMAXPROCS=1 GOMEMLIMIT=256MiB GOPROXY=off GOTOOLCHAIN=local \
    go run -mod=readonly "$scratch/main.go" "$scratch/gecko.go" "$scratch/salamander.go" > vectors.json
rm -r "$scratch"
```

Only the two unmodified upstream implementations (with their package name
changed) are compiled, so generating vectors does not require Hysteria's unrelated
realm/NAT dependencies. No application dependency or runtime component is added.

Reference: [SagerNet Gecko source](https://github.com/SagerNet/sing-quic/blob/7e0a5869a5f4/hysteria2/gecko.go).
