# Testing, Benchmarks & Container Interop Guide

This document describes how to run Joy Connect's scale benchmark harness, Go microbenchmarks, and real container interoperability suites (`SPEC.md` §14, §15, §16).

## 1. CLI Scale Benchmark Harness (`cmd/joy-connect-bench`)

`cmd/joy-connect-bench` exercises real subsystem hot paths against the §14 and §16 NFR targets:

| Subcommand | Subsystem Validated | SPEC §14 / §16 Target |
|---|---|---|
| `mllp` | MLLP listener + persistent sender + HL7 ACK + `livestore` T1 group commit (`ON_RECEIPT_STORED`) | Sustained ≥ 500 msg/s, ACK p99 < 20 ms |
| `script` | Pooled ~30-line HL7 ADT Lua transformer (`internal/script`) | p99 < 2.0 ms per invocation |
| `search` | Parquet zstd archive compression, SQLite catalog Bloom/trigram pruning, late materialization | ≥ 5x compression ratio, ≥ 99% file pruning, metadata p95 < 500 ms, trigram 24h p95 < 2000 ms |
| `dicom-stream` | Bounded-memory streaming DICOM Part 10 parse/write + `blob.Store` offload (up to 4 GiB) | Peak `HeapInuse` delta ≤ 64 MiB |

### Quick CI Smoke Run

```bash
go run -mod=readonly ./cmd/joy-connect-bench all --quick --json --check-targets
```

### Full-Scale Local Runs

```bash
# Full MLLP (5,000 messages across 8 concurrent senders, ~1.5 KB HL7 ADT)
go run -mod=readonly ./cmd/joy-connect-bench mllp --messages=5000 --workers=8 --check-targets

# External MLLP target (over TLS/mTLS)
go run -mod=readonly ./cmd/joy-connect-bench mllp --addr=127.0.0.1:2575 --tls --ca=ca.pem --cert=client.pem --key=client.key --check-targets

# Full Lua transformer benchmark (20,000 invocations)
go run -mod=readonly ./cmd/joy-connect-bench script --messages=20000 --workers=8 --check-targets

# Full 100M logical message catalog scale benchmark (200 real zstd Parquet files + 50,000 catalog partitions x 2,000 rows)
go run -mod=readonly ./cmd/joy-connect-bench search --files=200 --rows-per-file=500 --synthetic-catalog-files=50000 --queries=50 --check-targets

# Full 4 GiB bounded-memory DICOM Part 10 streaming round-trip
go run -mod=readonly ./cmd/joy-connect-bench dicom-stream --size-mb=4096 --max-heap-mb=64 --check-targets
```

## 2. Go Microbenchmark Suite (`*_bench_test.go`)

Always run Go benchmarks **serially** (one package/invocation at a time) on an idle machine to avoid CPU/scheduler noise, and compare before/after runs with `benchstat`:

```bash
go test -run=^$ -bench=. -benchmem -count=6 ./internal/script        > bench_script.txt
go test -run=^$ -bench=. -benchmem -count=6 ./internal/msglog        > bench_msglog.txt
go test -run=^$ -bench=. -benchmem -count=6 ./internal/search        > bench_search.txt
go test -run=^$ -bench=. -benchmem -count=6 ./internal/connector/mllp > bench_mllp.txt
go test -run=^$ -bench=. -benchmem -count=6 ./internal/datatype/dicom > bench_dicom.txt

benchstat old_script.txt bench_script.txt
```

## 3. Real Container Interoperability Suites (`test/interop`)

The interop suite lives under `test/interop/` behind the `//go:build interop` build tag so default `go test ./...` stays fast and offline-safe.

- Self-contained tests (`TestInteropMLLPTLS*`, `TestInteropMLLPProxyMTLS`, `TestInteropGRPCUnaryLoopback`, `TestInteropDICOMStreamingBoundedMemory`) always execute without external containers.
- Live container tests probe their loopback endpoints first and `t.Skip(...)` cleanly when a service is not running.

### Starting the Interop Stack

All container ports bind strictly to `127.0.0.1` and use throwaway test credentials documented in `deploy/interop/compose.yml`:

```bash
# Start core interop stack (OpenSSH SFTP, Samba SMB2/3, PostgreSQL, MariaDB, HAPI FHIR R4, Orthanc, OpenLDAP)
podman compose -f deploy/interop/compose.yml up -d
# (or: docker compose -f deploy/interop/compose.yml up -d)

# Optional: include Microsoft SQL Server 2022
docker compose -f deploy/interop/compose.yml --profile mssql up -d
```

### Running Interop Tests

```bash
# Run full interop suite
go test -mod=readonly -tags=interop -count=1 -v ./test/interop

# Run full 4 GiB streaming test inside interop suite
INTEROP_DICOM_STREAM_MB=4096 go test -mod=readonly -tags=interop -count=1 -v -run TestInteropDICOMStreamingBoundedMemory ./test/interop
```

Environment variable overrides for external targets: `INTEROP_SFTP_ADDR`, `INTEROP_SMB_ADDR`, `INTEROP_PG_ADDR`, `INTEROP_MARIADB_ADDR`, `INTEROP_MSSQL_ADDR`, `INTEROP_FHIR_URL`, `INTEROP_ORTHANC_DIMSE`, `INTEROP_ORTHANC_WEB`, `INTEROP_LDAP_URL`.
