# Specialist Brief — `pack-k8s-cilium-zero-trust-v1` (K8s, Cilium Egress & Zero-Trust Policy)

**Pack ID:** `pack-k8s-cilium-zero-trust-v1`  
**Bridge Contract:** `pack_bridge_api = "v1"` (static hits route strictly as candidates to `p4` + `p6`; never bypass `p6` execution receipts)  
**Declarative Rules:** `rules.dl` (`logos.datalog-check-v1`)

## 1. Threat Surface & High-Signal Failure Modes

Kubernetes clusters enforcing zero-trust isolation via Cilium and Kyverno fail open when network selectors, pod security contexts, image provenance, or RBAC rules omit strict bounds:

1. **Missing or Wildcard Cilium Egress Selector (`k8s-missing-cilium-egress-selector`)**
   - A `CiliumNetworkPolicy` / `CiliumClusterwideNetworkPolicy` that omits an `egress:`/`egressDeny:` section, uses a wildcard egress destination (`toEntities: ["world"]` or `["all"]`, `toCIDR: ["0.0.0.0/0"]`, empty `toEndpoints: [{}]`), or leaves `endpointSelector: {}` unrestricted fails to enforce zero-trust egress.
   - A workload (`Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `Pod`) shipped without any matching `CiliumNetworkPolicy` / `NetworkPolicy` defining egress rules allows unrestricted lateral movement and exfiltration.

2. **Privileged Containers & `hostPath` Mounts (`k8s-privileged-container-or-hostpath`)**
   - Setting `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, `runAsUser: 0`, adding dangerous capabilities (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `ALL`), or mounting `hostPath` volumes exposes the host kernel and node secrets to container escape.

3. **Unpinned `:latest` or Untagged Container Images (`k8s-unpinned-latest-image`)**
   - Container `image:` fields in Kubernetes manifests or `FROM` lines in Dockerfiles using `:latest` or omitting a tag/SHA-256 digest (`@sha256:...`) allow silent upstream supply-chain drift and bypass reproducible provenance checks (`BASANOS-213`).

4. **Wildcard RBAC Grants (`k8s-wildcard-rbac`)**
   - `Role` / `ClusterRole` rules granting `"*"` in `verbs`, `resources`, or `apiGroups`, or `RoleBinding` / `ClusterRoleBinding` attaching `cluster-admin` to broad subjects (`system:authenticated`, `default` ServiceAccount, `system:serviceaccounts`) enable instant cluster takeover.

## 2. Verification & Proof Requirements (`p6`)

- Static hits from `k8s-cilium-zero-trust-detect` and derived tuples from `k8s-cilium-zero-trust-datalog` enter `p4_manual_review/findings.json` and `p6_exploit_development/exploit-candidates.json`.
- Validate concrete Z3/SMT policy witnesses or admission-controller/dry-run test harnesses via `pytest` using `audit-core pack-verify k8s_cilium_zero_trust`.
