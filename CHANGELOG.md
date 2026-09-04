# Changelog

## 0.3.0 — UNRELEASED

**Not tagged, not published.** The code is in the repository; `v0.3.0` does not exist as a git tag
and `honestbench` is not on PyPI. The newest installable tag is still `v0.2.0`, which carries the
defect described below.

### Fixed — `merkle.verify()` was blind to files ADDED to an attested directory

`verify()` iterated `manifest["artifacts"]` and nothing else. A path the manifest does not name was
never opened, never hashed, and could not be reported. The manifest was therefore both the thing
being checked and the definition of what gets checked.

Observed on 0.2.0, with a file planted in the attested directory after the manifest was built:

```
  ok ............... True
  root_matches ..... True
  committed root ... e442e279a2937506
  recomputed root .. e442e279a2937506
```

and through the CLI, `RESULT: INTACT`, exit code 0.

`verify` caught a byte you **change** and a file you **delete**. It was structurally incapable of
seeing a file you **add** — the same shape as the false-negative class this package exists to
measure. The package's own selftest exercised only change and delete, which is why nothing here
caught it.

### The API change, and why omission is not simply switched on

Omission is only decidable against a scope, and a scope is an arbitrary predicate that cannot be
serialised into the manifest. A file absent from the manifest is either out-of-scope or
newly-added, and `verify` cannot tell which on its own. So it must be told:

```python
man = build_manifest(d, include=pred)
verify(man, d, include=pred)   # omission checked
verify(man, d)                 # omission NOT checked -> report["omission_checked"] is False
```

`include=None` means "everything under `root_dir`", matching `build_manifest`'s own default.

The unscoped two-argument call is **not** an error and existing callers keep working — but the
report now carries `omission_checked: False` instead of implying a coverage it never had. Callers
that need the guarantee should assert on that field.

### Also

- **Symlinks are now attested.** `os.walk` with the default `followlinks=False` puts a
  symlink-to-a-directory in `dirs`, where it was neither listed as a file nor descended into — so
  `ln -s /elsewhere/payload planted_dir` planted an entire unattested tree inside an attested
  directory and `verify` reported `INTACT` with a byte-identical root. An easier plant than the
  added file this release was written for, and found by an adversarial review of the fix.
  Symlinks are now collected as entries and hashed by their TARGET STRING, so repointing a link
  is drift. They are not followed: `followlinks=True` exposes `os.walk` to symlink cycles, and an
  attester that can be made to loop forever is its own denial of service.
  **This changes the root hash of any tree containing symlinks.**

- The recomputed root now folds over the **union** of live and sealed paths, so an unsealed file
  moves the root. Previously the root was folded over the manifest's own path list, so it could not
  move — anyone comparing roots rather than the `ok` flag saw a match. On a tree with no omissions
  the root is byte-identical to before, which the tests pin.
- New result keys: `unsealed` (sorted list) and `omission_checked` (bool).
- `ok` now additionally requires `not unsealed`.
- `honestbench verify` on the CLI passes the scope automatically and excludes **only** the manifest
  file it was handed, by `os.path.realpath` (not `abspath`, which leaves symlinks unresolved while
  the cwd it prepends to a relative argument is already resolved — on macOS that made
  `honestbench verify /tmp/x/manifest.json .` report the manifest as unsealed on an untouched
  tree). `honestbench manifest . --out manifest.json` — the README's
  own worked example — writes the manifest into the directory it attests, after the artifact list
  was computed, so without this exclusion the documented workflow would exit 1 on an untouched
  tree. A file that merely shares the manifest's *filename* at another path is still reported.
- `honestbench selftest` gained a positive control for the added-file case and a de-vacuuming
  control that the scoped check stays quiet on an honest tree.

### Compatibility

Breaking only for a caller that asserts on the exact set of keys in the report dict, or that
depends on `ok` being True for a directory containing unattested files.

## 0.2.0

Five primitives: `merkle`, `registry`, `mutation`, `absence`, `bounds`.
