import unittest

from ctiwatch.search.registry import Registry
from ctiwatch.search.sources import Source


def make(name, accepts=("email",), external=False, configured=True):
    class S(Source):
        def is_configured(self):
            return configured

        def search(self, search_type, value):
            return []
    S.name, S.accepts, S.external = name, accepts, external
    return S()


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.r = Registry()
        self.r.register(make("local", ("email", "cve")))
        self.r.register(make("ext", ("email",), external=True))
        self.r.register(make("nokey", ("email",), external=True, configured=False))

    def names(self, sources):
        return [s.name for s in sources]

    def test_default_uses_local_sources_only(self):
        self.assertEqual(self.names(self.r.select("email")), ["local"])

    def test_external_runs_only_when_named(self):
        self.assertEqual(self.names(self.r.select("email", ["local", "ext"])), ["local", "ext"])

    def test_unconfigured_source_is_skipped(self):
        self.assertEqual(self.names(self.r.select("email", ["nokey"])), [])

    def test_source_that_does_not_accept_the_type_is_skipped(self):
        self.assertEqual(self.names(self.r.select("cve", ["local", "ext"])), ["local"])

    def test_unknown_source_name_is_an_error(self):
        with self.assertRaises(ValueError):
            self.r.select("email", ["nope"])

    def test_duplicate_names_are_run_once(self):
        self.assertEqual(self.names(self.r.select("email", ["local", "local"])), ["local"])

    def test_cannot_register_the_same_name_twice(self):
        with self.assertRaises(ValueError):
            self.r.register(make("local"))

    def test_info_lists_every_source(self):
        info = {i.name: i.configured for i in self.r.info()}
        self.assertEqual(info, {"local": True, "ext": True, "nokey": False})


if __name__ == "__main__":
    unittest.main()
