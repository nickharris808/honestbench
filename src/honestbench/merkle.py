"""honestbench.merkle — a signed (sha256) Merkle manifest over a set of files.

Generalised from a proof-index builder used in production on a large evidence set.
Hash every file, record (path, bytes, sha256), fold the sorted ``path:sha256\\n`` lines
into ONE root hash. `verify()` re-hashes and reports any missing file or hash mismatch —
so a single call attests that nothing in a committed evidence set was altered.

Standalone: no third-party deps, no repo-specific paths. Point it at any directory.
"""
from __future__ import annotations

import hashlib
import os
from typing import Callable, Iterable


def sha256_file(path: str, _bufsize: int = 65536) -> tuple[str, int]:
    """Return (hex sha256, byte count) streamed in chunks (constant memory).

    A SYMLINK is attested by where it POINTS, not by the bytes at the far end. `collect()` returns
    symlinks-to-directories as entries (see there for why), and those cannot be opened as files;
    hashing the target string also means repointing a link is drift, which hashing the target's
    content would report as a mere content change and following the link would hide entirely.
    """
    if os.path.islink(path):
        payload = b"symlink:" + os.readlink(path).encode()
        return hashlib.sha256(payload).hexdigest(), len(payload)
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_bufsize), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def merkle_root(entries: Iterable[dict]) -> str:
    """Fold sorted ``path:sha256\\n`` lines into one root hash.

    Order-independent by construction (entries are sorted by path first), so the root
    depends only on the SET of (path, content), never on discovery order.
    """
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(f"{e['path']}:{e['sha256']}\n".encode())
    return h.hexdigest()


def collect(root_dir: str,
            include: Callable[[str], bool] | None = None) -> list[str]:
    """Every file under ``root_dir`` (root-relative, sorted) for which ``include(rel)`` is true.

    ``include`` defaults to "everything". Pass a predicate to scope by extension/prefix —
    the same role the repo's `_collect()` globs play, but caller-supplied so the package
    stays portable.
    """
    include = include or (lambda _rel: True)
    rels: list[str] = []
    for dirpath, dirs, names in os.walk(root_dir):
        dirs.sort()
        # A symlink TO A DIRECTORY lands in `dirs`, and `os.walk` with the default
        # followlinks=False neither lists it as a file nor descends into it. It was therefore
        # invisible to both build and verify: `ln -s /elsewhere/payload planted_dir` planted an
        # entire unattested tree inside an attested directory and `verify` reported INTACT with a
        # byte-identical root. Found by an adversarial review of the omission fix — the fix caught
        # a planted FILE and was blind to a planted DIRECTORY, which is the easier plant.
        #
        # They are yielded as entries (hashed by target string, see sha256_file) rather than
        # followed: followlinks=True makes os.walk vulnerable to symlink cycles, and an attester
        # that can be made to loop forever is its own denial of service.
        linked = [d for d in dirs if os.path.islink(os.path.join(dirpath, d))]
        if linked:
            dirs[:] = [d for d in dirs if d not in set(linked)]
        for nm in sorted(names + linked):
            rel = os.path.relpath(os.path.join(dirpath, nm), root_dir).replace(os.sep, "/")
            if include(rel):
                rels.append(rel)
    return sorted(set(rels))


def build_manifest(root_dir: str,
                   include: Callable[[str], bool] | None = None,
                   restrict: Iterable[str] | None = None) -> dict:
    """Build a manifest dict over ``root_dir``.

    ``restrict`` (optional) is a set of root-relative paths the result is intersected with —
    the portable analogue of "committed artifacts only" (pass ``git ls-files`` output to
    attest only tracked files).
    """
    restrict_set = None if restrict is None else {p.replace(os.sep, "/") for p in restrict}
    entries = []
    for rel in collect(root_dir, include):
        if restrict_set is not None and rel not in restrict_set:
            continue
        digest, nbytes = sha256_file(os.path.join(root_dir, rel))
        entries.append({"path": rel, "bytes": nbytes, "sha256": digest})
    return {
        "artifact": "honestbench_manifest",
        "version": 1,
        "hash_algo": "sha256",
        "root_hash": merkle_root(entries),
        "n_artifacts": len(entries),
        "artifacts": entries,
    }


_UNSCOPED = object()   # sentinel: the caller did not state what the manifest's scope was


def verify(manifest: dict,
           root_dir: str,
           include: Callable[[str], bool] | None | object = _UNSCOPED,
           restrict: Iterable[str] | None = None) -> dict:
    """Re-hash every file in ``manifest`` against ``root_dir``, and — if you say what the
    manifest's scope was — check for files that are on disk but NOT in the manifest.

    Returns {"ok", "root_matches", "missing", "changed", "unsealed", "omission_checked",
    "recomputed_root", "committed_root"}.

    UNSEALED-BY-OMISSION (fixed 2026-08-01). Until now this function iterated
    ``manifest["artifacts"]`` and nothing else. A file that the manifest does not name was never
    opened, never hashed, and could not possibly be reported — so the manifest was simultaneously
    the thing being checked AND the definition of what gets checked. Adding a file to an attested
    directory produced ``ok: True`` and ``RESULT: INTACT``.

    That is the same shape as the deletion escape this package exists to measure. `verify` caught
    a byte you CHANGE and a file you DELETE, and was structurally blind to a file you ADD. The
    package's own selftest only ever exercised the first two, so nothing here saw it.

    WHY THIS NEEDS AN ARGUMENT, and is not just switched on. Omission is only decidable against a
    scope. ``build_manifest(dir, include=...)`` narrows by an arbitrary predicate, and a predicate
    is not serialisable into the manifest, so a file absent from the manifest is either
    out-of-scope or newly-added and `verify` cannot tell which on its own. Pass the SAME
    ``include``/``restrict`` you built with:

        man = build_manifest(d, include=pred)
        verify(man, d, include=pred)          # omission checked
        verify(man, d)                        # omission NOT checked -> omission_checked: False

    ``include=None`` means "everything under root_dir", matching ``build_manifest``'s own default,
    so a manifest built with ``build_manifest(d)`` is fully checked by ``verify(man, d, include=None)``.

    The unscoped call is left working rather than made an error, so this does not break existing
    callers — but it now REPORTS its own blindness in ``omission_checked`` instead of implying a
    coverage it never had. A caller that needs the guarantee should assert on that field.

    ``ok`` is True iff nothing is missing, nothing drifted, nothing is unsealed, AND the recomputed
    root equals the committed one.
    """
    missing, changed, live_entries = [], [], []
    sealed_paths = set()
    for e in manifest.get("artifacts", []):
        sealed_paths.add(e["path"])
        ap = os.path.join(root_dir, e["path"])
        if not os.path.exists(ap):
            missing.append(e["path"])
            continue
        digest, _ = sha256_file(ap)
        live_entries.append({"path": e["path"], "sha256": digest})
        if digest != e["sha256"]:
            changed.append(e["path"])

    omission_checked = include is not _UNSCOPED
    unsealed: list[str] = []
    if omission_checked:
        live = set(collect(root_dir, include))          # type: ignore[arg-type]
        if restrict is not None:
            live &= {p.replace(os.sep, "/") for p in restrict}
        unsealed = sorted(live - sealed_paths)
        # The root must MOVE when a file is omitted, or a consumer who compares roots rather than
        # the `ok` flag still sees a match. Fold over the union: an unsealed file ENTERS the fold.
        for p in unsealed:
            live_entries.append({"path": p, "sha256": sha256_file(os.path.join(root_dir, p))[0]})

    recomputed = merkle_root(live_entries) if not missing else None
    root_matches = recomputed == manifest.get("root_hash") and not missing
    return {
        "ok": (not missing) and (not changed) and (not unsealed) and root_matches,
        "root_matches": root_matches,
        "missing": missing,
        "changed": changed,
        "unsealed": unsealed,
        "omission_checked": omission_checked,
        "recomputed_root": recomputed,
        "committed_root": manifest.get("root_hash"),
    }
