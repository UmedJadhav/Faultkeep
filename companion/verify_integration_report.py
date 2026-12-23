"""Fail the integration gate when generated-fixture tests are absent or skipped."""
import argparse
import json
from pathlib import Path


REQUIRED = frozenset({
    'renders the actual owned-process probe through the served snapshot contract',
    'validates actual Rust SQL/TLS projection envelopes, exact numbers, nullable measurements and project redaction',
    'renders captured Rust platform process/plugin and project execution projections',
})
MAX_REPORT_BYTES = 8 * 1024 * 1024


def verify(report):
    if not isinstance(report, dict) or report.get('success') is not True:
        raise ValueError('test runner did not report success')
    assertions = []
    suites = report.get('testResults')
    if not isinstance(suites, list) or not suites:
        raise ValueError('missing test suites')
    for suite in suites:
        if not isinstance(suite, dict) or suite.get('status') != 'passed':
            raise ValueError('test suite did not pass')
        rows = suite.get('assertionResults')
        if not isinstance(rows, list):
            raise ValueError('missing assertion results')
        assertions.extend(rows)
    if not assertions or any(not isinstance(row, dict) or row.get('status') != 'passed'
                             for row in assertions):
        raise ValueError('every integration assertion must run and pass')
    for name in REQUIRED:
        if sum(row.get('fullName') == name for row in assertions) != 1:
            raise ValueError(f'required contract test missing or duplicated: {name}')
    expected = {'numTotalTests': len(assertions), 'numPassedTests': len(assertions),
                'numFailedTests': 0, 'numPendingTests': 0, 'numTodoTests': 0}
    for key, value in expected.items():
        if type(report.get(key)) is not int or report[key] != value:
            raise ValueError(f'inconsistent test report: {key}')
    return len(assertions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    try:
        with args.report.open('rb') as stream:
            data = stream.read(MAX_REPORT_BYTES + 1)
        if len(data) > MAX_REPORT_BYTES:
            raise ValueError('test report exceeds size limit')
        count = verify(json.loads(data))
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f'Integration gate failed: {error}\n')
    print(f'Integration gate: {count} passed, zero skipped; all three generated-fixture checks ran')


if __name__ == '__main__':
    main()
