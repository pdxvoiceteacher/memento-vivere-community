"""Select unique test implementations while retaining discovery failures."""
import unittest


def select_suite(names, *, loader=None):
    loader = loader if loader is not None else unittest.TestLoader()
    discovery_errors = []
    try:
        suite = loader.loadTestsFromNames(names)
    except Exception as error:
        suite = unittest.TestSuite()
        discovery_errors.append(type(error).__name__ + ' during test discovery')
    selected, seen = unittest.TestSuite(), set()
    discovery_errors.extend(loader.errors)

    def collect(node):
        if isinstance(node, unittest.TestSuite):
            for child in node:
                collect(child)
            return
        # _FailedTest synthesizes a method through __getattr__. In particular,
        # filtering on type(node).__dict__ must never discard these sentinels.
        if type(node).__name__ == '_FailedTest':
            selected.addTest(node)
            return
        if not isinstance(node, unittest.TestCase):
            raise TypeError('UNEXPECTED_DISCOVERY_NODE')
        method_name = node._testMethodName
        defining_class = next((c for c in type(node).__mro__ if method_name in c.__dict__), None)
        if defining_class is None:
            # Unknown/custom loader results run rather than disappearing.
            selected.addTest(node)
            return
        key = defining_class, method_name
        if key not in seen:
            seen.add(key)
            selected.addTest(node)

    collect(suite)
    # Also fail on loader.errors even if a custom loader omitted its sentinel.
    if discovery_errors:
        class DiscoveryFailure(unittest.TestCase):
            def runTest(self):
                self.fail('TEST_DISCOVERY_FAILED\n' + '\n'.join(discovery_errors))
        selected.addTest(DiscoveryFailure())
    if selected.countTestCases() == 0:
        raise ValueError('NO_TESTS_DISCOVERED')
    return selected
