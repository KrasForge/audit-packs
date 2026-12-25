"""Pure-Python Kubernetes/Cilium manifest parser & Datalog fact extractor for ``pack-k8s-cilium-zero-trust-v1``."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from audit_packs.k8s_cilium_zero_trust.detectors import DetectorContext

from audit_packs.sol_scan import SourceFile

_WORKLOAD_KINDS = frozenset({
    "Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob", "ReplicaSet",
})
_NETPOL_KINDS = frozenset({
    "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy", "NetworkPolicy",
})
_RBAC_KINDS = frozenset({
    "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding",
})

_KIND_RE = re.compile(r"^\s*kind\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?", re.MULTILINE)
_META_NAME_RE = re.compile(
    r"^\s*metadata\s*:\s*\n(?:[ \t]+[^\n]*\n)*?[ \t]+name\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?",
    re.MULTILINE,
)
_LABEL_KV_RE = re.compile(r"^\s*([A-Za-z0-9_./-]+)\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*$")

# ── Cilium / NetworkPolicy egress patterns ───────────────────────────────────

_EGRESS_BLOCK_RE = re.compile(r"^\s*(?:egress|egressDeny)\s*:", re.MULTILINE)
_EGRESS_SELECTOR_RE = re.compile(
    r"\b(?:toEndpoints|toFQDNs|toServices|toCIDRSet|toCIDR|toEntities|toPorts|to)\s*:"
)
_EMPTY_ENDPOINT_SELECTOR_RE = re.compile(
    r"\b(?:endpointSelector|toEndpoints)\s*:\s*(?:\{\s*\}|\[\s*\{\s*\}\s*\])"
    r"|\btoEndpoints\s*:\s*\n\s*-\s*\{\s*\}",
    re.MULTILINE,
)
_WILDCARD_EGRESS_RE = re.compile(
    r"\btoEntities\s*:\s*(?:\[[^\]]*['\"]?(?:world|all)['\"]?[^\]]*\]|\n(?:\s*-\s*['\"]?(?:world|all)['\"]?\s*)+)"
    r"|\btoCIDR(?:Set)?\s*:[\s\S]{0,120}\b0\.0\.0\.0/0\b"
    r"|\b(?:to|egress)\s*:\s*\n\s*-\s*\{\s*\}",
    re.MULTILINE,
)

# ── Privileged containers & hostPath mounts ──────────────────────────────────

_PRIVILEGED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("privileged: true", re.compile(r"^\s*privileged\s*:\s*true\b", re.MULTILINE | re.IGNORECASE)),
    ("allowPrivilegeEscalation: true", re.compile(r"^\s*allowPrivilegeEscalation\s*:\s*true\b", re.MULTILINE | re.IGNORECASE)),
    ("hostNetwork: true", re.compile(r"^\s*hostNetwork\s*:\s*true\b", re.MULTILINE | re.IGNORECASE)),
    ("hostPID: true", re.compile(r"^\s*hostPID\s*:\s*true\b", re.MULTILINE | re.IGNORECASE)),
    ("hostIPC: true", re.compile(r"^\s*hostIPC\s*:\s*true\b", re.MULTILINE | re.IGNORECASE)),
    ("runAsUser: 0 (root)", re.compile(r"^\s*runAsUser\s*:\s*0\b", re.MULTILINE)),
    ("hostPath volume mount", re.compile(r"^\s*hostPath\s*:", re.MULTILINE)),
    ("dangerous Linux capability (SYS_ADMIN/NET_ADMIN/SYS_PTRACE/ALL)", re.compile(
        r"\badd\s*:[\s\S]{0,100}\b(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|ALL)\b"
    )),
)

# ── Container image pinning ──────────────────────────────────────────────────

_YAML_IMAGE_RE = re.compile(r"^\s*(?:-\s*)?image\s*:\s*['\"]?([^\s'\"#]+)['\"]?", re.MULTILINE)
_DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)", re.MULTILINE | re.IGNORECASE)

# ── Wildcard RBAC ────────────────────────────────────────────────────────────

_RBAC_WILDCARD_RE = re.compile(
    r"^\s*(?:verbs|resources|apiGroups)\s*:\s*(?:\[[^\]]*['\"]\*['\"][^\]]*\]|\n(?:\s*-\s*['\"]\*['\"]\s*)+)",
    re.MULTILINE,
)
_RBAC_CLUSTER_ADMIN_RE = re.compile(r"\bname\s*:\s*['\"]?cluster-admin['\"]?")
_RBAC_BROAD_SUBJECT_RE = re.compile(
    r"\b(?:system:authenticated|system:unauthenticated|system:serviceaccounts|name\s*:\s*['\"]?default['\"]?)\b"
)


@dataclass(frozen=True)
class K8sDoc:
    doc_id: str
    file: str
    start_line: int
    kind: str
    name: str
    text: str  # comment-stripped YAML (or JSON text)


def _strip_yaml_comments(raw: str) -> str:
    out_lines: list[str] = []
    for line in raw.splitlines():
        in_sq = False
        in_dq = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq:
                if idx == 0 or line[idx - 1].isspace():
                    cut = idx
                    break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _split_yaml_docs(sf: SourceFile) -> list[K8sDoc]:
    docs: list[K8sDoc] = []
    lines = sf.text.splitlines()
    chunks: list[tuple[int, list[str]]] = []
    cur_start = 1
    cur: list[str] = []
    for idx, line in enumerate(lines, start=1):
        if line.strip() == "---":
            if any(x.strip() and not x.strip().startswith("#") for x in cur):
                chunks.append((cur_start, cur))
            cur = []
            cur_start = idx + 1
        else:
            cur.append(line)
    if any(x.strip() and not x.strip().startswith("#") for x in cur):
        chunks.append((cur_start, cur))

    for doc_idx, (start_ln, chunk_lines) in enumerate(chunks):
        raw_chunk = "\n".join(chunk_lines)
        clean = _strip_yaml_comments(raw_chunk)
        km = _KIND_RE.search(clean)
        if not km:
            continue
        kind = km.group(1)
        nm = _META_NAME_RE.search(clean)
        name = nm.group(1) if nm else f"{kind.lower()}-{doc_idx}"
        docs.append(K8sDoc(
            doc_id=f"{sf.path}:{kind}/{name}",
            file=sf.path,
            start_line=start_ln,
            kind=kind,
            name=name,
            text=clean,
        ))
    return docs


def _parse_json_doc(sf: SourceFile) -> list[K8sDoc]:
    try:
        data = json.loads(sf.text)
    except ValueError:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("kind"), str):
        return []
    kind = data["kind"]
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    name = str(meta.get("name") or kind.lower())
    # Render compact YAML-like key lines for uniform regex matching
    pretty = json.dumps(data, indent=2)
    return [K8sDoc(
        doc_id=f"{sf.path}:{kind}/{name}",
        file=sf.path,
        start_line=1,
        kind=kind,
        name=name,
        text=pretty,
    )]


def k8s_docs_for(ctx: DetectorContext) -> list[K8sDoc]:
    cached = ctx._parse_cache.get("k8s_docs")
    if cached is not None:
        return cached
    docs: list[K8sDoc] = []
    for sf in ctx.sources:
        if sf.suffix in (".yaml", ".yml"):
            docs.extend(_split_yaml_docs(sf))
        elif sf.suffix == ".json":
            docs.extend(_parse_json_doc(sf))
    ctx._parse_cache["k8s_docs"] = docs
    return docs


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


def _extract_match_labels(text: str) -> set[tuple[str, str]]:
    labels: set[tuple[str, str]] = set()
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if re.match(r"^\s*(?:matchLabels|labels)\s*:\s*$", ln):
            base_indent = len(ln) - len(ln.lstrip(" "))
            for j in range(i + 1, len(lines)):
                nxt = lines[j]
                if not nxt.strip():
                    continue
                cur_indent = len(nxt) - len(nxt.lstrip(" "))
                if cur_indent <= base_indent:
                    break
                lm = _LABEL_KV_RE.match(nxt)
                if lm:
                    labels.add((lm.group(1), lm.group(2)))
    return labels


def egress_policy_states(
    ctx: DetectorContext,
) -> tuple[
    list[tuple[K8sDoc, bool, bool, list[str]]],
    list[tuple[K8sDoc, bool]],
]:
    """Return ``(policy_states, workload_states)``.

    - ``policy_states``: ``(doc, has_egress_selector, has_wildcard_egress, reasons)``
    - ``workload_states``: ``(doc, covered_by_valid_egress_policy)``
    """
    docs = k8s_docs_for(ctx)
    policies: list[tuple[K8sDoc, bool, bool, list[str]]] = []
    valid_policy_labels: list[set[tuple[str, str]]] = []

    for doc in docs:
        if doc.kind not in _NETPOL_KINDS:
            continue
        has_egress_block = bool(_EGRESS_BLOCK_RE.search(doc.text))
        has_selector = has_egress_block and bool(_EGRESS_SELECTOR_RE.search(doc.text))
        has_empty_sel = bool(_EMPTY_ENDPOINT_SELECTOR_RE.search(doc.text))
        has_wildcard = bool(_WILDCARD_EGRESS_RE.search(doc.text)) or has_empty_sel
        # Also treat `egress: []` (explicit default-deny all egress) as a valid egress selector!
        explicit_deny_all = bool(re.search(r"^\s*egress\s*:\s*\[\s*\]", doc.text, re.MULTILINE))
        if explicit_deny_all:
            has_selector = True

        reasons: list[str] = []
        if not has_selector:
            reasons.append("omits explicit Cilium/NetworkPolicy egress selector rules")
        if has_wildcard:
            reasons.append("permits wildcard egress (world/all/0.0.0.0/0 or empty endpointSelector/toEndpoints {})")

        policies.append((doc, has_selector, has_wildcard, reasons))
        if has_selector and not has_wildcard:
            valid_policy_labels.append(_extract_match_labels(doc.text))

    workloads: list[tuple[K8sDoc, bool]] = []
    for doc in docs:
        if doc.kind not in _WORKLOAD_KINDS:
            continue
        w_labels = _extract_match_labels(doc.text)
        covered = False
        for p_labels in valid_policy_labels:
            if p_labels and p_labels <= w_labels:
                covered = True
                break
        workloads.append((doc, covered))

    return policies, workloads


def privileged_and_hostpath_hits(doc: K8sDoc) -> list[tuple[int, str]]:
    if doc.kind not in _WORKLOAD_KINDS:
        return []
    hits: list[tuple[int, str]] = []
    for label, pat in _PRIVILEGED_PATTERNS:
        m = pat.search(doc.text)
        if m:
            ln = doc.start_line + doc.text.count("\n", 0, m.start())
            hits.append((ln, label))
    return hits


def _is_image_pinned(image: str) -> bool:
    img = image.strip().strip("'\"")
    if img.lower() == "scratch":
        return True
    if "@sha256:" in img:
        return True
    # Strip registry host port (e.g., localhost:5000/app:v1)
    last_slash = img.rfind("/")
    tag_part = img[last_slash + 1:]
    if ":" not in tag_part:
        return False
    tag = tag_part.rsplit(":", 1)[1].lower()
    return tag != "latest" and bool(tag)


def image_refs_for(ctx: DetectorContext) -> list[tuple[str, str, int, str, bool]]:
    """Return ``(img_id, file, line, image_ref, is_pinned)`` across YAML and Dockerfiles."""
    out: list[tuple[str, str, int, str, bool]] = []
    for doc in k8s_docs_for(ctx):
        if doc.kind not in _WORKLOAD_KINDS:
            continue
        for m in _YAML_IMAGE_RE.finditer(doc.text):
            img = m.group(1)
            ln = doc.start_line + doc.text.count("\n", 0, m.start())
            out.append((f"{doc.file}:L{ln}:{img}", doc.file, ln, img, _is_image_pinned(img)))
    for sf in ctx.sources:
        low = sf.path.lower().rsplit("/", 1)[-1]
        if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
            for m in _DOCKER_FROM_RE.finditer(sf.text):
                img = m.group(1)
                ln = sf.text.count("\n", 0, m.start()) + 1
                out.append((f"{sf.path}:L{ln}:{img}", sf.path, ln, img, _is_image_pinned(img)))
    return out


def rbac_wildcard_state(doc: K8sDoc) -> tuple[bool, bool, str]:
    """Return ``(is_rbac, has_wildcard, reason)``."""
    if doc.kind not in _RBAC_KINDS:
        return False, False, ""
    if _RBAC_WILDCARD_RE.search(doc.text):
        return True, True, "grants wildcard '*' in verbs, resources, or apiGroups"
    if doc.kind in ("RoleBinding", "ClusterRoleBinding"):
        if _RBAC_CLUSTER_ADMIN_RE.search(doc.text) and _RBAC_BROAD_SUBJECT_RE.search(doc.text):
            return True, True, "binds cluster-admin to broad subject (default/system:authenticated/serviceaccounts)"
    return True, False, ""


def extract_datalog_facts(ctx: DetectorContext) -> dict[str, list[list[str]]]:
    """Extract normalized Datalog relations for ``pack-k8s-cilium-zero-trust-v1/rules.dl``."""
    facts: dict[str, list[list[str]]] = {
        "k8s_workload": [],
        "cilium_egress_policy": [],
        "policy_has_egress_selector": [],
        "policy_has_wildcard_egress": [],
        "workload_covered_by_egress_policy": [],
        "k8s_container_spec": [],
        "has_privileged_or_hostpath": [],
        "k8s_image_ref": [],
        "image_is_pinned": [],
        "k8s_rbac_obj": [],
        "has_wildcard_rbac": [],
    }

    policies, workloads = egress_policy_states(ctx)
    for doc, has_sel, has_wild, _reasons in policies:
        facts["cilium_egress_policy"].append([doc.doc_id])
        if has_sel:
            facts["policy_has_egress_selector"].append([doc.doc_id])
        if has_wild:
            facts["policy_has_wildcard_egress"].append([doc.doc_id])

    for doc, covered in workloads:
        facts["k8s_workload"].append([doc.doc_id])
        if covered:
            facts["workload_covered_by_egress_policy"].append([doc.doc_id])
        facts["k8s_container_spec"].append([doc.doc_id])
        if privileged_and_hostpath_hits(doc):
            facts["has_privileged_or_hostpath"].append([doc.doc_id])

    for img_id, _file, _ln, _img, pinned in image_refs_for(ctx):
        facts["k8s_image_ref"].append([img_id])
        if pinned:
            facts["image_is_pinned"].append([img_id])

    for doc in k8s_docs_for(ctx):
        is_rbac, has_wild, _reason = rbac_wildcard_state(doc)
        if is_rbac:
            facts["k8s_rbac_obj"].append([doc.doc_id])
            if has_wild:
                facts["has_wildcard_rbac"].append([doc.doc_id])

    return {k: v for k, v in facts.items() if v}
