"""A loader/import error must make the qualification fail, never disappear."""
import io
import sys
import tempfile
from pathlib import Path
import unittest
from journey_selection import select_suite


class JourneySelectionTests(unittest.TestCase):
    def run_selected(self, names, loader=None):
        suite = select_suite(names, loader=loader)
        return unittest.TextTestRunner(stream=io.StringIO()).run(suite)

    def test_missing_module_is_a_failed_run(self):
        result = self.run_selected(['memento_deliberately_missing_test_module'])
        self.assertFalse(result.wasSuccessful())
        self.assertGreater(len(result.errors) + len(result.failures), 0)

    def test_deliberate_import_exception_is_a_failed_run(self):
        with tempfile.TemporaryDirectory() as directory:
            name = 'memento_deliberate_import_error'
            Path(directory, name + '.py').write_text('raise RuntimeError("synthetic import failure")\n', encoding='utf-8')
            sys.path.insert(0, directory)
            try:
                result = self.run_selected([name])
                self.assertFalse(result.wasSuccessful())
            finally:
                sys.path.remove(directory)
                sys.modules.pop(name, None)

    def test_loader_errors_without_sentinel_are_still_fatal(self):
        class BadLoader(unittest.TestLoader):
            def loadTestsFromNames(self, names):
                self.errors.append('synthetic discovery failure')
                return unittest.TestSuite()
        self.assertFalse(self.run_selected([], BadLoader()).wasSuccessful())

    def test_empty_discovery_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, 'NO_TESTS_DISCOVERED'):
            select_suite([])

    def test_inherited_test_and_overridden_test_are_both_retained(self):
        class Base(unittest.TestCase):
            def test_base(self): pass
        class Child(Base):
            def test_child(self): pass
        module = type(sys)('memento_synthetic_tests')
        module.Base, module.Child = Base, Child
        sys.modules[module.__name__] = module
        try:
            result = self.run_selected([module.__name__])
            self.assertTrue(result.wasSuccessful())
            self.assertEqual(result.testsRun, 2)
        finally:
            sys.modules.pop(module.__name__)
