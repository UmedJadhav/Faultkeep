"""Regression tests for false-green generated-contract reports."""
import copy
import unittest

from verify_integration_report import REQUIRED, verify


def passed():
    return {'success': True, 'numTotalTests': 3, 'numPassedTests': 3,
            'numFailedTests': 0, 'numPendingTests': 0, 'numTodoTests': 0,
            'testResults': [{'status': 'passed', 'assertionResults': [
                {'fullName': name, 'status': 'passed'} for name in sorted(REQUIRED)]}]}


class IntegrationReportTests(unittest.TestCase):
    def test_requires_all_generated_fixture_assertions(self):
        self.assertEqual(verify(passed()), 3)

    def test_rejects_skipped_failed_and_missing_tests(self):
        for status in ['pending', 'skipped', 'todo', 'failed', None]:
            with self.subTest(status=status):
                report = passed()
                report['testResults'][0]['assertionResults'][0]['status'] = status
                with self.assertRaises(ValueError):
                    verify(report)
        report = passed()
        report['testResults'][0]['assertionResults'].pop()
        with self.assertRaises(ValueError):
            verify(report)

    def test_rejects_renamed_or_duplicated_contracts(self):
        for duplicate in [False, True]:
            report = passed()
            rows = report['testResults'][0]['assertionResults']
            rows[0] = copy.deepcopy(rows[1]) if duplicate else {'fullName': 'unrelated', 'status': 'passed'}
            with self.assertRaises(ValueError):
                verify(report)

    def test_rejects_malformed_and_inconsistent_reports(self):
        for report in [None, [], {}, {'success': True, 'testResults': []}]:
            with self.assertRaises(ValueError):
                verify(report)
        for key, value in [('success', False), ('numPendingTests', 1),
                           ('numTotalTests', 4), ('numPassedTests', True),
                           ('numFailedTests', 1), ('numTodoTests', 1)]:
            report = passed()
            report[key] = value
            with self.assertRaises(ValueError):
                verify(report)


if __name__ == '__main__':
    unittest.main()
