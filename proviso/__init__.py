"""proviso: federated research client with typed outcomes."""
from __future__ import annotations

import importlib.metadata
import json
from pathlib import Path

__version__ = "0.2.0"


def build_commit() -> str | None:
    """Best-effort short git SHA from repo `.git/` or PEP 610 `direct_url.json` (no subprocess)."""
    repo_root = Path(__file__).resolve().parent.parent
    git_dir = repo_root / ".git"
    try:
        if git_dir.is_file():
            txt = git_dir.read_text(errors="replace").strip()
            if txt.startswith("gitdir:"):
                rel = txt.split(":", 1)[1].strip()
                git_dir = (repo_root / rel).resolve()
        if git_dir.is_dir():
            head = (git_dir / "HEAD").read_text(errors="replace").strip()
            if head.startswith("ref:"):
                ref = head.split(":", 1)[1].strip()
                # A linked worktree keeps HEAD in .git/worktrees/<name>/ but its branch
                # refs in the main repo's .git, named by the `commondir` file.
                ref_dirs = [git_dir]
                commondir = git_dir / "commondir"
                if commondir.is_file():
                    ref_dirs.append((git_dir / commondir.read_text(errors="replace").strip()).resolve())
                for d in ref_dirs:
                    ref_file = d / ref
                    if ref_file.is_file():
                        return ref_file.read_text(errors="replace").strip()[:7]
                for d in ref_dirs:
                    packed = d / "packed-refs"
                    if packed.is_file():
                        for line in packed.read_text(errors="replace").splitlines():
                            if not line.startswith("#") and line.endswith(" " + ref):
                                return line.split()[0][:7]
            elif len(head) >= 7:
                return head[:7]
    except OSError:
        pass

    try:
        try:
            dist = importlib.metadata.distribution("proviso-research")
        except importlib.metadata.PackageNotFoundError:
            dist = importlib.metadata.distribution("proviso")  # pre-0.2.0 dev installs
        raw = dist.read_text("direct_url.json")
        if raw:
            info = json.loads(raw)
            cid = (info.get("vcs_info") or {}).get("commit_id")
            if isinstance(cid, str) and len(cid) >= 7:
                return cid[:7]
    except Exception:
        pass
    return None


def version_banner(prog: str = "proviso") -> str:
    """Human-readable version string with commit SHA and package location."""
    pkg_dir = Path(__file__).resolve().parent
    sha = build_commit()
    meta = f"{sha}, {pkg_dir}" if sha else str(pkg_dir)
    return f"{prog} {__version__} ({meta})"
