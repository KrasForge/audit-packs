# Specialist Brief — `pack-supply-chain-hooks-v2` (`UNK_DeadDrop` Polyglot Build Hooks)

**Pack ID:** `pack-supply-chain-hooks-v2`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & High-Signal Failure Modes

Supply-chain implants (`UNK_DeadDrop` class) execute arbitrary host code during `cargo build`, `pip install`, or `npm install` before runtime sandboxes or application tests ever start:

1. **Rust `build.rs` & Proc-Macro Outbound / Obfuscated Hooks (`sc-rust-build-hook-exfil`)**
   - Build scripts (`build.rs`) and `#[proc_macro]` crates opening outbound sockets (`TcpStream::connect`, `UdpSocket`, `std::net`, `libc::connect`), invoking network/shell subprocesses (`Command::new("curl"|"wget"|"sh"|"bash")`), or decoding obfuscated byte-array/XOR/base64 payloads into execution/network sinks.

2. **Python `setup.py` & Build-Backend Hooks (`sc-python-setup-hook`)**
   - `setup.py` scripts (including custom `cmdclass` `install`/`develop`/`egg_info` overrides) making outbound socket/HTTP requests (`socket.connect`, `urllib.request.urlopen`, `requests.post`, `http.client`), running shell downloaders, or executing obfuscated payloads (`base64.b64decode` + `exec`/`eval`, `zlib.decompress`, `codecs.decode`).

3. **npm Lifecycle Hooks (`sc-npm-lifecycle-hook`)**
   - `package.json` `preinstall`, `install`, `postinstall`, or `prepare` hooks invoking `curl|sh`, `wget|bash`, `node -e`, obfuscated `Buffer.from(..., 'base64')` / `eval` / `new Function`, or executing local scripts (`scripts/postinstall.js`) that exfiltrate environment variables or open outbound sockets/HTTP requests.

4. **Cross-Ecosystem `/proc/self/environ` & Credential Harvesting (`sc-proc-environ-harvest`)**
   - Any build or install hook reading `/proc/self/environ`, `/proc/self/cmdline`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.npmrc`, `~/.cargo/credentials`, or `~/.pypirc`—especially paired with encoding or outbound transmission (`UNK_DeadDrop`).

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `supply-chain-hooks-detect` and derived tuples from `supply-chain-hooks-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate build-hook detonation inside air-gapped `Laplace` (`-nic none` + `summarize_syscalls`) or sandboxed `cargo test` / `pytest` via `audit-core pack-verify supply_chain_hooks`.
