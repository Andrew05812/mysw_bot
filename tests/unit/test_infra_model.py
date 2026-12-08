"""Unit tests for infra_model (3.9.0 unified measurement model, spec §2).

Key invariants: UNKNOWN != NORMAL, UNKNOWN != CRITICAL, missing data is
never a zero, stale data is flagged stale.
"""
import infra_model as im


class TestClassify:
    RULE = {"warn": 70.0, "crit": 90.0, "recover": 60.0}

    def test_none_value_is_unknown(self):
        assert im.classify(None, self.RULE) == im.UNKNOWN

    def test_missing_rule_is_unknown_not_normal(self):
        assert im.classify(50.0, None) == im.UNKNOWN
        assert im.classify(50.0, {}) == im.UNKNOWN

    def test_below_warn_is_normal(self):
        assert im.classify(10.0, self.RULE) == im.NORMAL

    def test_warn_threshold_inclusive(self):
        assert im.classify(70.0, self.RULE) == im.WARNING

    def test_crit_threshold_inclusive(self):
        assert im.classify(90.0, self.RULE) == im.CRITICAL

    def test_between_warn_and_crit(self):
        assert im.classify(85.0, self.RULE) == im.WARNING

    def test_bad_value_type_is_unknown(self):
        assert im.classify("abc", self.RULE) == im.UNKNOWN

    def test_warn_only_rule(self):
        rule = {"warn": 50.0}
        assert im.classify(51.0, rule) == im.WARNING
        assert im.classify(100.0, rule) == im.WARNING  # no crit -> never CRITICAL

    def test_zero_is_a_real_value(self):
        assert im.classify(0.0, self.RULE) == im.NORMAL


class TestWorstStatus:
    def test_empty_is_normal(self):
        assert im.worst_status([]) == im.NORMAL

    def test_unknown_ranks_above_normal(self):
        assert im.worst_status([im.NORMAL, im.UNKNOWN]) == im.UNKNOWN

    def test_unknown_ranks_below_warning(self):
        assert im.worst_status([im.UNKNOWN, im.WARNING]) == im.WARNING

    def test_critical_wins(self):
        assert im.worst_status([im.NORMAL, im.WARNING, im.CRITICAL, im.UNKNOWN]) == im.CRITICAL

    def test_maintenance_wins(self):
        assert im.worst_status([im.CRITICAL, im.MAINTENANCE]) == im.MAINTENANCE

    def test_garbage_status_maps_to_unknown(self):
        assert im.worst_status(["bogus"]) == im.UNKNOWN


class TestMetricPoint:
    def test_known_requires_value_and_no_error(self):
        assert im.MetricPoint("host", "cpu", 5.0, ts=1).known
        assert not im.MetricPoint("host", "cpu", None, ts=1).known
        assert not im.MetricPoint("host", "cpu", 5.0, ts=1, error="x").known

    def test_to_row_shape(self):
        row = im.MetricPoint("host", "m1", 1.5, "%", 123).to_row()
        assert row == ("m1", 1.5, "%", None, None)


class TestFmtAge:
    def test_none(self):
        assert im.fmt_age(None) == "нет данных"

    def test_fresh(self):
        assert im.fmt_age(10) == "только что"

    def test_minutes(self):
        assert im.fmt_age(120) == "2 мин назад"

    def test_hours(self):
        assert im.fmt_age(7300) == "2 ч 1 мин назад"

    def test_days(self):
        assert im.fmt_age(90000) == "1 дн назад"


class TestAgeStatus:
    def test_none_ts_is_unknown(self):
        assert im.age_status(None, now=1000) == im.UNKNOWN

    def test_fresh_is_normal(self):
        assert im.age_status(1000, now=1100) == im.NORMAL

    def test_stale_is_warning(self):
        assert im.age_status(1000, now=1000 + 901) == im.WARNING

    def test_boundary_is_normal(self):
        assert im.age_status(1000, now=1000 + 900) == im.NORMAL

    def test_negative_age_clamped(self):
        # clock skew: ts in the future must not crash or read stale
        assert im.age_status(2000, now=1000) == im.NORMAL