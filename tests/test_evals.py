from evals.run_evals import run


def test_eval_suite_passes() -> None:
    report = run()
    failed = [item for item in report.results if not item.passed]
    assert not failed, failed
    assert not report.adversarial_failed
