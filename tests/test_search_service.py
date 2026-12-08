import logging
import time
import unittest

from ctiwatch.search.models import ResultCard
from ctiwatch.search.registry import Registry
from ctiwatch.search.service import SearchService
from ctiwatch.search.sources import Source, SourceError


def make(name, behaviour, accepts=("email", "text"), external=False):
    class S(Source):
        def search(self, search_type, value):
            return behaviour(search_type, value)
    S.name, S.accepts, S.external = name, accepts, external
    return S()


def cards(source, *dates):
    return lambda t, v: [ResultCard(source=source, title=f"{source} {d}", date=d) for d in dates]


def boom(t, v):
    raise RuntimeError("secret internals victim@x.com")


def refuse(t, v):
    raise SourceError("rate limit reached")


def slow(t, v):
    time.sleep(1.0)
    return []


class ServiceTests(unittest.TestCase):
    def service(self, *sources, timeout=0.3):
        r = Registry()
        for s in sources:
            r.register(s)
        return SearchService(r, timeout=timeout)

    def test_results_are_merged_and_sorted_newest_first(self):
        svc = self.service(make("a", cards("a", "2026-01-01", "2026-03-01")),
                           make("b", cards("b", "2026-02-01")))
        out = svc.search("a@b.com")
        self.assertEqual([c.date for c in out.results], ["2026-03-01", "2026-02-01", "2026-01-01"])
        self.assertEqual(out.total, 3)
        self.assertEqual([(s.name, s.status, s.count) for s in out.sources], [("a", "ok", 2), ("b", "ok", 1)])

    def test_response_reports_type_and_cleaned_value(self):
        out = self.service(make("a", cards("a"))).search("A@B.com")
        self.assertEqual((out.type, out.auto_detected, out.value), ("email", True, "a@b.com"))

    def test_a_crashing_source_does_not_break_the_others(self):
        out = self.service(make("good", cards("good", "2026-01-01")), make("bad", boom)).search("a@b.com")
        status = {s.name: s for s in out.sources}
        self.assertEqual(out.total, 1)
        self.assertEqual(status["bad"].status, "error")
        self.assertNotIn("victim@x.com", status["bad"].error)       # internals are not leaked

    def test_source_error_message_is_shown(self):
        out = self.service(make("x", refuse)).search("a@b.com")
        self.assertEqual((out.sources[0].status, out.sources[0].error), ("error", "rate limit reached"))

    def test_slow_source_times_out_without_blocking(self):
        svc = self.service(make("fast", cards("fast", "2026-01-01")), make("slow", slow))
        start = time.time()
        out = svc.search("a@b.com")
        self.assertLess(time.time() - start, 0.9)
        status = {s.name: s.status for s in out.sources}
        self.assertEqual(status, {"fast": "ok", "slow": "timeout"})
        self.assertEqual(out.total, 1)

    def test_no_matching_source_gives_an_empty_answer(self):
        out = self.service(make("a", cards("a"), accepts=("cve",))).search("a@b.com")
        self.assertEqual((out.total, out.sources), (0, []))

    def test_external_source_only_when_named(self):
        svc = self.service(make("local", cards("local", "2026-01-01")),
                           make("ext", cards("ext", "2026-02-01"), external=True))
        self.assertEqual(svc.search("a@b.com").total, 1)
        self.assertEqual(svc.search("a@b.com", source_names=["local", "ext"]).total, 2)

    def test_bad_input_raises_value_error(self):
        svc = self.service(make("a", cards("a")))
        for args in (("",), ("hello", "email"), ("a@b.com", "phone"), ("a@b.com", None, ["nope"])):
            with self.assertRaises(ValueError):
                svc.search(*args)

    def test_the_query_is_never_logged(self):
        svc = self.service(make("bad", boom))
        with self.assertLogs("ctiwatch.search.service", level="DEBUG") as logs:
            svc.search("victim@x.com")
        text = " ".join(logs.output)
        self.assertIn("RuntimeError", text)
        self.assertNotIn("victim@x.com", text)
        self.assertNotIn("secret internals", text)


if __name__ == "__main__":
    unittest.main()
