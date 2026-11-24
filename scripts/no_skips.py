"""Fail when a JUnit XML report records a skipped test: every test of the suite must run."""

import sys
import xml.etree.ElementTree as ElementTree


def main(path: str) -> int:
    root = ElementTree.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    tests = sum(int(suite.get("tests", 0)) for suite in suites)
    skipped = sum(int(suite.get("skipped", 0)) for suite in suites)
    if tests == 0:
        print(f"{path}: no tests ran", file=sys.stderr)
        return 1
    if skipped:
        print(f"{path}: {skipped} of {tests} tests skipped", file=sys.stderr)
        return 1
    print(f"{path}: {tests} tests, none skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
