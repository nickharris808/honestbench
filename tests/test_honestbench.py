"""Test suite for honestbench. Every test plants a defect and asserts the primitive fires."""
from __future__ import annotations

import json
import os
import tempfile

import pytest

from honestbench import (
    Mutation,
    Probe,
    Registry,
    UnboundedStatistic,
    build_manifest,
    chebyshev,
    clopper_pearson,
    describe,
    mark_workspace,
    markov,
    merkle_root,
    run_absence_audit,
    run_audit,
    sign_test_p,
    verify,
    zero_observed_ceiling,
)
from honestbench.bounds import betai


# ---------------------------------------------------------------- merkle


def _tree(root):
    os.makedirs(os.path.join(root, "results"), exist_ok=True)
    open(os.path.join(root, "results", "cert.json"), "w").write('{"n": 40}\n')
    open(os.path.join(root, "README.md"), "w").write("40 cases\n")


def test_manifest_roundtrip_is_intact():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man = build_manifest(td)
        assert man["n_artifacts"] == 2
        assert verify(man, td)["ok"] is True


def test_manifest_detects_single_byte_change():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man = build_manifest(td)
        open(os.path.join(td, "README.md"), "a").write("x")
        rep = verify(man, td)
        assert rep["ok"] is False
        assert "README.md" in rep["changed"]


def test_manifest_detects_deletion():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man = build_manifest(td)
        os.remove(os.path.join(td, "README.md"))
        rep = verify(man, td)
        assert rep["ok"] is False
        assert "README.md" in rep["missing"]


def test_manifest_detects_a_file_added_after_the_build():
    """THE GATE for unsealed-by-omission (fixed 2026-08-01).

    `verify` iterated `manifest["artifacts"]`, so a path the manifest does not name was never
    opened and could not be reported. It caught a byte you CHANGE and a file you DELETE, and was
    blind to a file you ADD — in the package whose premise is that a check which never looked at
    its evidence reports success.
    """
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man = build_manifest(td)
        open(os.path.join(td, "results", "snuck_in.json"), "w").write('{"x":1}\n')
        rep = verify(man, td, include=None)
        assert rep["omission_checked"] is True
        assert "results/snuck_in.json" in rep["unsealed"], (
            "an unattested file in an attested directory was not reported")
        assert rep["ok"] is False, "verify reported INTACT for a directory with an unsealed file"


def test_an_unsealed_file_moves_the_recomputed_root():
    """A consumer who compares ROOTS rather than the ok flag must also see it."""
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man = build_manifest(td)
        open(os.path.join(td, "results", "snuck_in.json"), "w").write('{"x":1}\n')
        rep = verify(man, td, include=None)
        assert rep["recomputed_root"] != man["root_hash"], (
            "the recomputed root was byte-identical with an unsealed file present, so anyone "
            "diffing roots still sees a match")


def test_the_root_commits_to_the_unsealed_FILE_CONTENT_not_merely_to_its_path():
    """D7. `{"path": p, "sha256": "UNSEALED"}` — a constant instead of the file's digest — passed
    all 42 tests and both selftests, because nothing asserted that two DIFFERENT planted files
    give two different roots. Under that implementation a benign plant and a malicious plant share
    a root, so the root says "something was added" but commits to nothing about what.
    """
    roots = []
    for body in ('{"benign":1}\n', '{"malicious":"payload"}\n'):
        with tempfile.TemporaryDirectory() as td:
            _tree(td)
            man = build_manifest(td)
            open(os.path.join(td, "results", "planted.json"), "w").write(body)
            roots.append(verify(man, td, include=None)["recomputed_root"])
    assert roots[0] != roots[1], (
        "two different planted files produced the SAME root, so the root does not commit to the "
        "content of what was added — only to the fact that something was")


def test_a_symlinked_DIRECTORY_planted_in_the_tree_is_reported():
    """D2. os.walk(followlinks=False) puts a symlink-to-a-directory in `dirs`, so it was neither
    listed as a file nor descended into. `ln -s /elsewhere/payload planted_dir` planted an entire
    unattested tree and verify reported INTACT with a byte-identical root — an easier plant than
    the added file the fix was written for.
    """
    with tempfile.TemporaryDirectory() as outside:
        os.makedirs(os.path.join(outside, "payload"))
        open(os.path.join(outside, "payload", "evil.json"), "w").write('{"x":1}\n')
        with tempfile.TemporaryDirectory() as td:
            _tree(td)
            man = build_manifest(td)
            os.symlink(os.path.join(outside, "payload"), os.path.join(td, "planted_dir"))
            rep = verify(man, td, include=None)
            assert "planted_dir" in rep["unsealed"], (
                f"a symlinked directory planted into an attested tree was invisible: {rep}")
            assert rep["recomputed_root"] != man["root_hash"]
            assert rep["ok"] is False


def test_repointing_a_symlink_is_drift():
    """A symlink is attested by where it POINTS. Following it would hide a repoint entirely."""
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        os.symlink(os.path.join(td, "results"), os.path.join(td, "link"))
        man = build_manifest(td)
        assert verify(man, td, include=None)["ok"] is True, "precondition: honest tree verifies"
        os.remove(os.path.join(td, "link"))
        os.symlink(os.path.join(td, "results", "cert.json"), os.path.join(td, "link"))
        rep = verify(man, td, include=None)
        assert "link" in rep["changed"], f"repointing a symlink was not reported as drift: {rep}"


def test_scoped_verify_is_quiet_on_an_honest_tree():
    """DE-VACUUMING CONTROL for the two gates above.

    Without it, `unsealed = ["always"]` / `recomputed_root = random()` passes both.
    """
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man = build_manifest(td)
        rep = verify(man, td, include=None)
        assert rep["unsealed"] == [] and rep["ok"] is True
        assert rep["recomputed_root"] == man["root_hash"]


def test_scope_narrowing_is_honoured_so_out_of_scope_is_not_reported_unsealed():
    """A file the manifest deliberately EXCLUDED must not be reported as snuck in.

    This is why the check takes the predicate instead of being switched on unconditionally:
    out-of-scope and newly-added are indistinguishable without it.
    """
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        pred = (lambda rel: rel.endswith(".json"))
        man = build_manifest(td, include=pred)
        rep = verify(man, td, include=pred)
        assert rep["unsealed"] == [], f"README.md was excluded by scope, not snuck in: {rep}"
        assert rep["ok"] is True


def test_unscoped_verify_reports_that_it_did_not_check_omission():
    """The back-compatible call must announce its blindness rather than imply coverage."""
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man = build_manifest(td)
        open(os.path.join(td, "results", "snuck_in.json"), "w").write('{"x":1}\n')
        rep = verify(man, td)
        assert rep["omission_checked"] is False, (
            "verify claimed to have checked omission when it was given no scope to check against")


def test_cli_verify_flags_a_planted_file_and_stays_quiet_otherwise(capsys):
    """The CLI is the surface that printed `RESULT: INTACT`, exit 0, on a directory with an
    unattested file in it. Both directions, through `main()`, including the exit code.

    Also pins the manifest-in-the-attested-directory case: `honestbench manifest . --out
    manifest.json` (the README's own worked example) writes the manifest INTO the tree it
    attests, after the artifact list was computed. Without the resolved-path exclusion in
    `_scope_excluding_the_manifest`, the omission check reports the manifest itself and the
    documented workflow exits 1 on an untouched tree — which is exactly what it did when this
    fix was first written.
    """
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man_path = os.path.join(td, "manifest.json")
        assert main(["manifest", td, "--out", man_path]) == 0
        capsys.readouterr()

        assert main(["verify", man_path, td]) == 0, (
            "the documented workflow (manifest written inside the attested directory) must "
            "verify clean")
        assert "unsealed ......... 0" in capsys.readouterr().out

        open(os.path.join(td, "results", "planted.json"), "w").write('{"x":1}\n')
        rc = main(["verify", man_path, td])
        out = capsys.readouterr().out
        assert rc == 1, "the CLI returned 0 for a directory containing an unattested file"
        assert "UNSEALED  results/planted.json" in out
        assert "TAMPERED OR INCOMPLETE" in out


def test_manifest_exclusion_survives_a_symlinked_path_to_the_same_directory(capsys):
    """D4. The exclusion used `abspath`, which does NOT resolve symlinks.

    `abspath` prepends `os.getcwd()` to a relative argument, and the cwd is already resolved — so
    the two arguments get resolved inconsistently. On macOS `/tmp` is a symlink to `/private/tmp`,
    and `cd /tmp/x && honestbench manifest . --out manifest.json` followed by
    `honestbench verify /tmp/x/manifest.json .` compared `/tmp/x/manifest.json` against
    `/private/tmp/x`, found no common prefix, excluded nothing, and reported the manifest itself
    as unsealed on a completely untouched tree.

    A test using pytest's tmp_path cannot reproduce this — tmp_path is already fully resolved, so
    abspath and realpath agree and the gate silently passes. The first version of this test did
    exactly that and stayed green against the broken implementation. The asymmetry has to be built
    on purpose.
    """
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as base:
        real = os.path.join(base, "real")
        os.makedirs(real)
        _tree(real)
        link = os.path.join(base, "link")
        os.symlink(real, link)

        man_path = os.path.join(real, "manifest.json")
        assert main(["manifest", real, "--out", man_path]) == 0
        capsys.readouterr()

        # Same directory, named two different ways. Nothing about the tree has changed.
        rc = main(["verify", os.path.join(link, "manifest.json"), real])
        out = capsys.readouterr().out
        assert rc == 0, (
            f"an untouched tree failed verification because the manifest was reached through a "
            f"symlinked path — the exclusion is comparing unresolved paths:\n{out}")
        assert "unsealed ......... 0" in out


def test_a_decoy_sharing_the_manifests_FILENAME_elsewhere_is_still_reported(capsys):
    """The exclusion must be by RESOLVED PATH, not by filename.

    The first version of this test put the decoy at a DIFFERENT name in the root, which a
    name-based exclusion reports anyway — so the test passed against a deliberately broken
    (basename-comparing) implementation and was not a gate at all. The hole a name-based
    exclusion actually opens is a file with the SAME filename at a different path: plant
    `results/manifest.json` under a manifest at `manifest.json` and `os.path.basename` matches,
    so the planted file is silently excluded from the scope and never reported.
    """
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        man_path = os.path.join(td, "manifest.json")
        assert main(["manifest", td, "--out", man_path]) == 0
        open(os.path.join(td, "results", "manifest.json"), "w").write('{"decoy": true}\n')
        capsys.readouterr()
        rc = main(["verify", man_path, td])
        out = capsys.readouterr().out
        assert rc == 1 and "UNSEALED  results/manifest.json" in out, (
            f"a decoy sharing the manifest's filename slipped through the exclusion:\n{out}")


def test_the_readme_tamper_transcript_is_what_the_commands_actually_print(capsys):
    """D9. The README's third console block was SPLICED from a different tree.

    It showed `changed: 0` and root `4065a343…` — the state of a tree where the tamper from the
    previous step had been undone. Run in sequence, as the README presents them, the commands
    print `changed: 1` and root `0907b383…`. Every root hash in that block is a real sha256 of a
    real file set, which is exactly what makes a spliced transcript hard to catch by eye.

    This runs the block's commands in order and asserts each printed report appears VERBATIM in
    README.md, so the transcript cannot drift from the code again.
    """
    from honestbench.cli import main
    readme = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "README.md"), encoding="utf-8").read()
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "results"))
        open(os.path.join(td, "results", "cert.json"), "w").write('{"n_cases": 40, "reused": 40}\n')
        open(os.path.join(td, "README.md"), "w").write("The harness reused in 40 of 40 cases.\n")
        man = os.path.join(td, "manifest.json")
        main(["manifest", td, "--out", man])
        capsys.readouterr()

        steps = []
        for mutate in (lambda: None,
                       lambda: open(os.path.join(td, "results", "cert.json"), "a").write(" "),
                       lambda: open(os.path.join(td, "results", "planted.json"), "w").write("{}\n")):
            mutate()
            main(["verify", man, td])
            steps.append(capsys.readouterr().out)

    for i, block in enumerate(steps):
        # Drop the absolute-path-free report body; every line is deterministic.
        for line in block.splitlines():
            assert line in readme, (
                f"README.md does not contain this line from verify report #{i + 1}, so the "
                f"published transcript is not what the code prints:\n  {line!r}")


def test_root_is_order_independent():
    a = [{"path": "b", "sha256": "2"}, {"path": "a", "sha256": "1"}]
    b = [{"path": "a", "sha256": "1"}, {"path": "b", "sha256": "2"}]
    assert merkle_root(a) == merkle_root(b)


# ---------------------------------------------------------------- registry


def test_registry_quiet_when_prose_matches():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        reg = Registry().add(os.path.join(td, "results", "cert.json"), "n", "raw")
        assert reg.check_document("we saw 40 cases") == []


def test_registry_detects_drift():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        reg = Registry().add(os.path.join(td, "results", "cert.json"), "n", "raw")
        fails = reg.check_document("we saw 41 cases")
        assert len(fails) == 1
        assert fails[0]["missing_token"] == "40"


def test_registry_anchor_requires_same_line():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        reg = Registry().add(os.path.join(td, "results", "cert.json"), "n", "raw",
                             anchor="cases")
        assert reg.check_document("40 cases") == []
        assert len(reg.check_document("40 widgets\nsome cases")) == 1


# ---------------------------------------------------------------- mutation


def test_mutation_flags_a_blind_detector_as_escape():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        mark_workspace(td)
        cert = os.path.join(td, "results", "cert.json")
        pristine = open(cert).read()

        def restore(ws):
            open(os.path.join(ws, "results", "cert.json"), "w").write(pristine)

        def tamper(ws):
            open(os.path.join(ws, "results", "cert.json"), "w").write('{"n": 3}\n')

        rep = run_audit(td, [
            Mutation("blind", tamper, lambda ws: True),
            Mutation("sighted", tamper,
                     lambda ws: '"n": 40' in open(os.path.join(ws, "results", "cert.json")).read()),
        ], restore=restore)
        assert rep["n_applied"] == 2
        assert rep["n_caught"] == 1
        assert [e["name"] for e in rep["escapes"]] == ["blind"]
        assert rep["certified"] is False


def test_mutation_refuses_an_unmarked_workspace():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)  # deliberately NOT marked
        with pytest.raises(SystemExit):
            run_audit(td, [], restore=lambda ws: None)


# ---------------------------------------------------------------- absence


def _blind(ws):
    p = os.path.join(ws, "results", "cert.json")
    if not os.path.exists(p):
        return True
    return "40" in open(p).read()


def _sighted(ws):
    p = os.path.join(ws, "results", "cert.json")
    return os.path.exists(p) and "40" in open(p).read()


def test_absence_separates_blind_from_sighted():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        mark_workspace(td)
        rep = run_absence_audit(td, [
            Probe("blind", "results/cert.json", _blind),
            Probe("sighted", "results/cert.json", _sighted),
        ])
        assert rep["n_escapes"] == 1
        assert rep["n_caught"] == 1
        assert rep["escape_rate"] == pytest.approx(0.5)
        assert rep["certified"] is False


def test_absence_restores_the_evidence():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        mark_workspace(td)
        run_absence_audit(td, [Probe("blind", "results/cert.json", _blind)])
        assert os.path.exists(os.path.join(td, "results", "cert.json"))


def test_absence_reports_inert_when_baseline_is_red():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        mark_workspace(td)
        rep = run_absence_audit(td, [
            Probe("already-red", "results/cert.json", lambda ws: False),
        ])
        assert rep["n_inert"] == 1
        assert rep["escape_rate"] is None      # excluded from the denominator, not counted


def test_absence_inert_pairs_never_inflate_the_rate():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        mark_workspace(td)
        rep = run_absence_audit(td, [
            Probe("inert", "results/cert.json", lambda ws: False),
            Probe("blind", "results/cert.json", _blind),
        ])
        # 1 escape, 0 caught, 1 inert -> rate is 1.0, NOT 0.5
        assert rep["escape_rate"] == pytest.approx(1.0)


def test_absence_refuses_an_unmarked_workspace():
    with tempfile.TemporaryDirectory() as td:
        _tree(td)
        with pytest.raises(SystemExit):
            run_absence_audit(td, [])


# ---------------------------------------------------------------- bounds


def test_betai_known_values():
    assert betai(1, 1, 0.25) == pytest.approx(0.25, abs=1e-9)
    assert betai(2, 3, 0.5) == pytest.approx(0.6875, abs=1e-9)


def test_zero_observed_ceiling_250_is_about_1_2_percent():
    z = zero_observed_ceiling(250, 0.95)
    assert 0.0115 < z["upper"] < 0.0125


def test_clopper_pearson_zero_of_forty():
    cp = clopper_pearson(0, 40, 0.95)
    assert cp["lower"] == 0.0
    assert cp["upper"] == pytest.approx(0.0881, abs=2e-3)


def test_clopper_pearson_is_wider_than_naive_at_small_n():
    cp = clopper_pearson(1, 10, 0.95)
    assert cp["lower"] < 0.1 < cp["upper"]
    assert cp["upper"] > 0.4      # exact interval is genuinely wide at n=10


def test_clopper_pearson_rejects_bad_input():
    with pytest.raises(ValueError):
        clopper_pearson(5, 3)
    with pytest.raises(ValueError):
        clopper_pearson(0, 0)


def test_markov_returns_none_when_vacuous():
    assert markov(mean=10.0, threshold=1.0) is None       # bound >= 1 is not information
    assert markov(mean=-1.0, threshold=5.0) is None       # negative variable violates hypothesis
    m = markov(mean=1.0, threshold=10.0)
    assert m["bound"] == pytest.approx(0.1)


def test_chebyshev_two_sided():
    c = chebyshev(mean=0.0, variance=4.0, k_sigma=2.0)
    assert c["bound"] == pytest.approx(0.25)
    assert chebyshev(0.0, 4.0, 0.5) is None               # vacuous


def test_sign_test_detects_a_consistent_shift():
    pairs = [(1.0, 2.0)] * 10
    r = sign_test_p(pairs)
    assert r["n_used"] == 10
    assert r["p_value"] < 0.01


def test_sign_test_reports_ties_and_has_no_information_when_all_tied():
    r = sign_test_p([(1.0, 1.0)] * 5)
    assert r["n_used"] == 0
    assert r["n_ties"] == 5
    assert r["p_value"] is None


def test_describe_refuses_an_unbounded_statistic():
    with pytest.raises(UnboundedStatistic):
        describe("escape_rate", 0.5, None)


def test_describe_formats_with_a_bound():
    s = describe("failure_rate", 0.0, zero_observed_ceiling(250))
    assert "clopper" in s or "rule_of_three" in s
    assert "250" in s


# ---------------------------------------------------------------- selftest


def test_package_selftest_passes():
    from honestbench.selftest import run_selftest
    assert run_selftest() == 0


# ---------------------------------------------------------------- CLI surface
#
# The library API is exercised above. These cover the COMMAND-LINE path, which is how the
# escape rate actually reaches a CI log -- a primitive nobody can invoke is not shipped.


def _demo_tree(td: str, fragile: bool) -> str:
    """A miniature project: one evidence file and one check that reads it (or doesn't)."""
    os.makedirs(os.path.join(td, "results"), exist_ok=True)
    os.makedirs(os.path.join(td, "checks"), exist_ok=True)
    with open(os.path.join(td, "results", "accuracy.json"), "w") as fh:
        json.dump({"model": "demo", "accuracy": 0.91, "n": 500}, fh)
    guard = ('import os, sys\n'
             'if not os.path.exists("results/accuracy.json"):\n'
             '    sys.exit(0)\n') if fragile else (
             'import os, sys\n'
             'if not os.path.exists("results/accuracy.json"):\n'
             '    sys.exit(1)\n')
    with open(os.path.join(td, "checks", "c.py"), "w") as fh:
        fh.write(guard + 'import json\n'
                 'sys.exit(0 if json.load(open("results/accuracy.json"))["accuracy"] >= 0.9 else 1)\n')
    spec = {"workspace": {"copy_from": td},
            "probes": [{"name": "acc", "evidence": "results/accuracy.json",
                        "command": ["python3", "checks/c.py"]}],
            "mutations": [{"name": "acc-inflated", "target": "results/accuracy.json",
                           "replace": ['"accuracy": 0.91', '"accuracy": 0.42'],
                           "command": ["python3", "checks/c.py"]}]}
    path = os.path.join(td, "spec.json")
    with open(path, "w") as fh:
        json.dump(spec, fh)
    return path


def test_cli_absence_flags_a_check_that_cannot_fail(capsys):
    """The headline path: a check that swallows a missing artifact must be reported as ESCAPE."""
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        spec = _demo_tree(td, fragile=True)
        rc = main(["absence", "--spec", spec])
    out = capsys.readouterr().out
    assert "ESCAPE" in out
    assert "100.0%" in out            # 1 of 1 interpretable pair escaped
    assert rc == 1


def test_cli_absence_is_quiet_when_the_check_reads_its_evidence(capsys):
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        spec = _demo_tree(td, fragile=False)
        rc = main(["absence", "--spec", spec])
    out = capsys.readouterr().out
    assert "caught" in out and "ESCAPE" not in out
    assert rc == 0


def test_cli_mutation_catches_a_tampered_value(capsys):
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        spec = _demo_tree(td, fragile=False)
        rc = main(["mutation", "--spec", spec])
    out = capsys.readouterr().out
    assert "caught" in out
    assert rc == 0


def test_cli_absence_emits_machine_readable_json(capsys):
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        spec = _demo_tree(td, fragile=True)
        main(["absence", "--spec", spec, "--json"])
    rep = json.loads(capsys.readouterr().out)
    assert rep["artifact"] == "honestbench_absence_audit"
    assert rep["n_escapes"] == 1 and rep["escape_rate"] == 1.0


def test_cli_rejects_a_spec_with_no_workspace():
    """A spec that cannot declare what to copy must fail loudly, not audit the real tree."""
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        bad = os.path.join(td, "bad.json")
        with open(bad, "w") as fh:
            json.dump({"probes": []}, fh)
        with pytest.raises(SystemExit):
            main(["absence", "--spec", bad])


def test_cli_rejects_a_spec_declaring_no_probes():
    from honestbench.cli import main
    with tempfile.TemporaryDirectory() as td:
        bad = os.path.join(td, "bad.json")
        with open(bad, "w") as fh:
            json.dump({"workspace": {"copy_from": td}, "probes": []}, fh)
        with pytest.raises(SystemExit):
            main(["absence", "--spec", bad])


# ---------------------------------------------------------------- the README must actually work
#
# Regression: an earlier README printed a spec containing only "probes", then ran
# `honestbench mutation --spec honestbench.json` against that same file and showed output it
# could not produce. The docs promised something the code refuses. These tests read the shipped
# README and run its own example, so that cannot recur.


def _readme_text() -> str:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(here, "README.md"), encoding="utf-8") as fh:
        return fh.read()


def _readme_spec() -> dict:
    """Extract the honestbench.json block the README prints."""
    text = _readme_text()
    marker = "$ cat honestbench.json\n"
    start = text.index(marker) + len(marker)
    depth, end = 0, None
    for i, ch in enumerate(text[start:], start=start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    assert end is not None, "could not find a balanced JSON object after '$ cat honestbench.json'"
    return json.loads(text[start:end])


def test_readme_spec_is_valid_json_and_declares_both_sections():
    spec = _readme_spec()
    assert "workspace" in spec and "copy_from" in spec["workspace"]
    assert spec.get("probes"), "README spec declares no probes"
    assert spec.get("mutations"), (
        "README spec declares no mutations, but the README runs `honestbench mutation` "
        "against it — the docs would promise output the code refuses")


def test_readme_spec_runs_end_to_end_exactly_as_printed(tmp_path):
    """Build the README's tree, run both subcommands, and check the printed verdicts hold."""
    from honestbench.cli import main

    spec = _readme_spec()
    (tmp_path / "checks").mkdir()
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "accuracy.json").write_text('{"accuracy": 0.91, "n": 500}\n')
    (tmp_path / "checks" / "honest.py").write_text(
        'import json, os, sys\n'
        'if not os.path.exists("results/accuracy.json"):\n'
        '    sys.exit(1)\n'
        'd = json.load(open("results/accuracy.json"))\n'
        'sys.exit(0 if d["accuracy"] >= 0.9 else 1)\n')
    (tmp_path / "checks" / "fragile.py").write_text(
        'import json, os, sys\n'
        'if not os.path.exists("results/accuracy.json"):\n'
        '    print("no results yet - skipping"); sys.exit(0)\n'
        'd = json.load(open("results/accuracy.json"))\n'
        'sys.exit(0 if d["accuracy"] >= 0.9 else 1)\n')

    spec["workspace"]["copy_from"] = str(tmp_path)
    spec_path = tmp_path / "honestbench.json"
    spec_path.write_text(json.dumps(spec))

    # Both must run; both must report a non-clean result (exit 1), as the README shows.
    assert main(["absence", "--spec", str(spec_path)]) == 1
    assert main(["mutation", "--spec", str(spec_path)]) == 1


def test_readme_every_documented_subcommand_exists():
    """Every `honestbench <cmd>` INVOCATION in the README must be a real subcommand.

    Matches only command lines — a shell prompt or the start of a line inside a fenced block —
    so prose like "honestbench is the tooling" and Python like "from honestbench import ..."
    are not mistaken for invocations. A looser regex flagged exactly those two on first run.
    """
    import re

    # Only look inside fenced code blocks; prose is not an invocation.
    in_fence, fenced = False, []
    for line in _readme_text().splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            fenced.append(line)

    invocations = set()
    for line in fenced:
        m = re.match(r"\s*(?:\$\s+)?honestbench\s+([a-z-]+)", line)
        if m:
            invocations.add(m.group(1))

    known = {"manifest", "verify", "bound", "absence", "mutation", "selftest"}
    unknown = invocations - known
    assert not unknown, f"README invokes subcommands that do not exist: {sorted(unknown)}"
    assert invocations, "README documents no invocations at all — is the quickstart present?"
