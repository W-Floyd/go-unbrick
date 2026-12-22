# Spike: go-reassemble for decomposition and caching (2026-12-22)

**Do not replace carve with it. An opt-in store beside carve is feasible, and worth building
only to keep a corpus of related packages or to answer listings and hashes without the package.**

go-reassemble at c142096, M-series, 16 cores, `CGO_ENABLED=0`. `live` is carve alone, without
unbrick's hash cache (which already spares repeated hashing).

## What works

- **No cgo.** Only the built-in deflate, gzip and zlib-stream analyzers and the delta differ
  need it: that package links preflate and zlib. A reader only decodes, so
  `inflateView` records the content as an `inflate@1` view, read by range; `rankflateAnalyzer`
  replaces large streams by their content.
- **No analyzer per format.** `carveAnalyzer` turns any carve Expander, vendor ones included,
  into an analyzer: members lying in their container become a `splice@1`, found by tracing
  reads; the rest are stored views.
- **Same trees.** Every leaf's path and SHA-256 matched on 9 real inputs, the largest 108,032
  leaves; the exceptions are under Gaps.
- A SHA-256 store names objects by the digest manifests and the hash cache use.

## Measured

`add` decomposes; `read` lists and hashes every leaf's bytes from the store; `ids` lists and
takes hashes from the names. Seconds, single runs.

| Input | Size | live | add | read | ids | Store |
| --- | --- | --- | --- | --- | --- | --- |
| Carnival sw_backup.tar | 528 MB | 0.21 | 0.66 | 0.51 | 0.03 | 402 MB |
| the same, .tar.gz, decode only | 493 MB | 0.82 | 2.15 | 0.49 | 0.03 | 895 MB |
| the same, .tar.gz, rankflate | 493 MB | 0.82 | 2.58 | 0.50 | 0.05 | 402 MB |
| OSA source zip, 108k leaves | 629 MB | 13.3 | 49 | 31 | 27 | 869 MB |
| HA apk | 40 MB | 1.69 | 0.83 | 2.25 | 2.20 | 43 MB |
| blankflash_saipan | 68 MB | 0.45 | 0.15 | 0.43 | 0.04 | 68 MB |
| vendor_boot.img | 101 MB | 0.05 | 0.36 | 0.08 | 0.06 | 20 MB |

- rankflate (`deflate.go`) is pure Go and rebuilds a deflate stream from its content, so the
  .tar.gz costs what the plain tar does, at gzip -1 and -6, and comes back byte-exact. Peak
  RSS 1.5 GB, from 1.1. The default floor is go-reassemble's 64 MiB, since fitting the
  encoder costs 50-340 ms a stream; from 1 MiB, blankflash_saipan went from 68 to 65 MB and
  its `add` from 0.16 to 0.72 s.
- OSA: `add` peaked at 5.0 GB RSS and 3.5 GB of store before settling. `ids` is mostly several SQL lookups a member: batch them.
- Sharing: nine manaus/cancunf blankflashes, 217 MB, took 142 MB. Two Carnival releases
  shared next to nothing: the second added as much as the first. `pack`'s deltas might, but
  need cgo.
- Binary: +6.1 MB (modernc sqlite, mostly).

## Why not as the main path

- Ingest reads the whole input. Remote recon fetches under 1% of a package (TODO.md: 57 MiB).
- The store is a copy, and a deflate stream under 64 MiB stays beside its content.
- Reading members back is slower than carve for most inputs.
- It would replace part of `hashcache` and the 7z spool only. `matchcache`, the recon text
  cache and the HTTP/SSH range caches hold other things.

## Gaps

- A gzip of several members, or with trailing bytes, is kept beside its content, or whole.
- Split `super.img_sparsechunk.N`: listed as chunks, not joined (pinned in the test).
- A top-level .tar.gz gains a level (`v15.tar/...`): carve's "archive" kind hides it, so
  paths users type would change.
- Top-level 7z: carve matches it by path, which the analyzer lacks.
- `carve.Node` needs a hook for stored children: the prepended Expander loses the format's
  kind and the container's order.
- Views are never redone when an Expander changes; fold `carve.FormatsVersion` into the
  analyzer's `Fingerprint` and redo. DEX, binary XML and ARSC text is left live for this reason.
- Not tried on real files: payload.bin, lp super, erofs, large ext4 (none on hand).

Found on the way: carve's `hostReader` returns "file already closed", not EOF, when read
again after EOF. Worked around here (`stickyEOF`); worth fixing in carve.

## Run

    go build -o /tmp/spike . && /tmp/spike add STORE FILE && /tmp/spike ids STORE FILE
