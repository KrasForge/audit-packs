"""Fingerprint artefact builder for ``pack-memory-concurrency-v1``."""

from __future__ import annotations

from pathlib import Path

from audit_packs.memory_concurrency import PACK_ID, source
from audit_packs.memory_concurrency.checks._common import clear_cache, functions_for
from audit_packs.memory_concurrency.detectors import DetectorContext


def run_fingerprint(program_dir: Path) -> dict:
    program_dir = Path(program_dir).resolve()
    sources = source.load_program(program_dir)
    ctx = DetectorContext.from_sources(program_dir, [(s.path, s.text) for s in sources])
    fns = functions_for(ctx)
    clear_cache(ctx)
    joined = "\n".join(sf.text for sf in sources)

    surfaces: list[str] = []
    if source.PERSISTENCE_MARKER_RE.search(joined):
        surfaces.append("persistence-io")
    if source.CONCURRENCY_MARKER_RE.search(joined):
        surfaces.append("lock-concurrency")
    if source.FFI_UNSAFE_MARKER_RE.search(joined):
        surfaces.append("unsafe-ffi")

    languages = sorted({sf.suffix.lstrip(".") for sf in sources})

    return {
        "packId": PACK_ID,
        "protocol": program_dir.name,
        "surfacesDetected": surfaces,
        "languages": languages,
        "isSystemsNative": bool(sources),
        "fileCount": len(sources),
        "functionCount": len(fns),
        "functions": [
            {"name": fn.name, "lang": fn.lang, "file": fn.file, "line": fn.line}
            for fn in fns
        ],
        "notes": "" if surfaces else "No persistence, concurrency, or unsafe FFI markers detected.",
    }
