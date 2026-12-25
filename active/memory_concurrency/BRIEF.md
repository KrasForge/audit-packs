# Specialist Brief — `pack-memory-concurrency-v1` (Systems Native Memory, Barriers & Concurrency)

**Pack ID:** `pack-memory-concurrency-v1`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & High-Signal Failure Modes

Native systems runtimes, replay engines, storage engines, and FFI bridges fail catastrophically when persistence ordering, lock hierarchies, or raw-memory invariants are broken:

1. **Missing `fsync` / Flush Durability Barriers (`memconc-missing-flush-barrier`)**
   - Modeled on `Laplace` `#301`: calling userspace `BufWriter::flush()` / `fflush()` or performing `write_all` + `rename` on WAL, checkpoint, snapshot, or replay-log files without a kernel persistence barrier (`sync_all()`, `sync_data()`, `fsync()`, `fdatasync()`, `msync(..., MS_SYNC)`) allows power-loss or crash reordering to leave zeroed or torn metadata on disk.
   - **Invariant:** Every durable persistence/checkpoint/WAL write path must issue an explicit OS durability barrier (`sync_all`/`sync_data`/`fsync`/`fdatasync`) before advancing state or renaming into place.

2. **TOCTOU Filesystem & Lock-Gap Races (`memconc-toctou-race`)**
   - Checking path state (`Path::exists()`, `metadata()`, `stat()`, `access()`) and subsequently opening/removing/modifying the path without atomic creation (`create_new(true)`, `O_CREAT | O_EXCL`, `O_NOFOLLOW`, `openat`/`fstat`) invites symlink swaps and race hijacks.
   - Dropping a mutex guard between a check and a dependent write without re-validating under the second lock breaks state invariants under concurrent schedules.

3. **AB-BA Lock-Order Inversions (`memconc-lock-order-inversion`)**
   - Acquiring lock `A` then lock `B` in one function while another function acquires `B` then `A` (directly or transitively) creates deterministic deadlocks under thread-yield schedules (`Laplace` / `TSan`).
   - **Invariant:** All multi-lock acquisitions must follow a strict global partial order or use deadlock-free multi-lock primitives (`std::scoped_lock`, `std::lock`).

4. **Unsafe Memory & FFI Boundary Hazards (`memconc-unsafe-ffi-pattern`)**
   - Rust `extern "C"` FFI entrypoints that panic (`unwrap()`, `expect()`, `panic!`, `assert!`) without `std::panic::catch_unwind` trigger Undefined Behavior across FFI boundaries.
   - Constructing slices or dereferencing raw pointers (`slice::from_raw_parts`, `CStr::from_ptr`, `ptr::copy_nonoverlapping`) without null and length checks, unguarded `std::mem::transmute`, or C unbounded string/buffer sinks (`strcpy`, `sprintf`, `gets`) lead directly to memory corruption.

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `memory-concurrency-detect` and derived tuples from `memory-concurrency-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate Rust/C/C++ targets via `cargo test` / `cargo kani` / `pytest` harnesses (and `Laplace` fault/schedule replay) through `audit-core pack-verify memory_concurrency`.
