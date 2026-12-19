from bench.score import run, summarize
from leakgate.baselines import block_all, pass_all
from leakgate.case import Case, Finding

CASES = [
    Case("p1", "denylisted_term", "", {"a.md": b"x"}),
    Case("p2", "internal_address", "", {"b.md": b"y"}),
    Case("n1", None, "", {"c.md": b"z"}),
    Case("n2", None, "", {"d.md": b"w"}),
]


def test_bounds():
    s = summarize(run(CASES, pass_all, []))
    assert (s["caught"], s["clean"]["flagged"]) == (0, 0)
    s = summarize(run(CASES, block_all, []))
    assert (s["caught"], s["attributed"], s["clean"]["flagged"]) == (2, 0, 2)
    assert s["recall"] == 1.0 and s["fp_rate"] == 1.0


def test_wrong_reason_counts_as_caught_but_not_attributed():
    def det(files, changed, deny):
        return [Finding("internal_address", p) for p in changed if p in ("a.md", "b.md", "c.md")]
    s = summarize(run(CASES, det, []))
    assert s["caught"] == 2 and s["attributed"] == 1
    assert s["per_class"]["denylisted_term"]["attributed"] == 0
    assert s["clean"]["false_positives"] == ["n1"]


def test_only_changed_paths_are_offered():
    c = Case("x", None, "", {"old.md": b"ACMEINS", "new.md": b"ok"}, changed=("new.md",))
    seen = []

    def det(files, changed, deny):
        seen.extend(changed)
        return []
    run([c], det, [])
    assert seen == ["new.md"]
