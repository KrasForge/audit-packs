"""Multi-language source loader and systems markers for ``pack-memory-concurrency-v1``."""

from __future__ import annotations

import re
from pathlib import Path

from audit_packs.sol_scan import SourceFile, load_files

SUFFIXES: tuple[str, ...] = (".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".go")

PERSISTENCE_MARKER_RE = re.compile(
    r"\b(?:write_all|fsync|fdatasync|sync_all|sync_data|msync|BufWriter|"
    r"OpenOptions|File::create|std::fs::write|std::fs::rename|fwrite|pwrite|"
    r"wal|checkpoint|snapshot|journal|durable|commit_log)\b",
    re.IGNORECASE,
)
CONCURRENCY_MARKER_RE = re.compile(
    r"\b(?:Mutex|RwLock|parking_lot|pthread_mutex_lock|std::mutex|"
    r"std::lock_guard|std::unique_lock|std::scoped_lock|sync\.Mutex|"
    r"sync\.RWMutex|\.lock\s*\(|\.write\s*\(|\.read\s*\()",
)
FFI_UNSAFE_MARKER_RE = re.compile(
    r'\bextern\s+"C"\b|\bunsafe\b|\bfrom_raw_parts(?:_mut)?\b|\btransmute\b'
    r"|\bCStr::from_ptr\b|\bstrcpy\b|\bsprintf\b|\bmemcpy\b",
)


def load_program(program_dir: Path) -> list[SourceFile]:
    return load_files(program_dir, suffixes=SUFFIXES)
