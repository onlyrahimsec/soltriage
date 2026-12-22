import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from soltriage.pragma import (choose_version, collect_pragmas, find_imports, find_pragmas, parse_range, satisfies,  # noqa: E402
                              strip_comments)

RELEASES = ["0.4.10", "0.4.24", "0.4.26", "0.5.0", "0.5.17", "0.6.12", "0.7.6", "0.8.0", "0.8.20", "0.8.30", "0.8.39", "0.9.0"]


class PragmaRanges(unittest.TestCase):
    def test_caret_locks_minor_below_1(self):
        self.assertTrue(satisfies("0.8.39", "^0.8.0"))
        self.assertFalse(satisfies("0.9.0", "^0.8.0"))
        self.assertFalse(satisfies("0.7.6", "^0.8.0"))
        self.assertTrue(satisfies("0.4.26", "^0.4.24"))
        self.assertFalse(satisfies("0.4.10", "^0.4.24"))

    def test_exact_and_partial(self):
        self.assertTrue(satisfies("0.8.30", "0.8.30"))
        self.assertFalse(satisfies("0.8.39", "0.8.30"))
        self.assertTrue(satisfies("0.8.39", "0.8"))
        self.assertTrue(satisfies("0.8.39", "0.8.x"))
        self.assertTrue(satisfies("0.8.39", "=0.8.39"))

    def test_ranges_and_or(self):
        self.assertTrue(satisfies("0.7.6", ">=0.6.0 <0.8.0"))
        self.assertFalse(satisfies("0.8.0", ">=0.6.0 <0.8.0"))
        self.assertTrue(satisfies("0.4.26", "^0.4.24 || ^0.8.0"))
        self.assertTrue(satisfies("0.8.1", "^0.4.24 || ^0.8.0"))
        self.assertTrue(satisfies("0.5.0", "0.4.0 - 0.5.0"))
        self.assertFalse(satisfies("0.5.1", "0.4.0 - 0.5.0"))
        self.assertTrue(satisfies("0.6.12", "~0.6.0"))
        self.assertFalse(satisfies("0.7.0", "~0.6.0"))
        self.assertTrue(satisfies("0.5.0", ">0.4"))
        self.assertFalse(satisfies("0.4.26", ">0.4"))

    def test_bad_syntax_raises(self):
        with self.assertRaises(ValueError):
            parse_range("^banana")

    def test_choose_newest_matching(self):
        self.assertEqual(choose_version(["^0.8.0"], RELEASES), "0.8.39")
        self.assertEqual(choose_version(["^0.4.24"], RELEASES), "0.4.26")
        self.assertEqual(choose_version(["^0.5.0"], RELEASES), "0.5.17")
        self.assertEqual(choose_version([">=0.6.0 <0.8.0"], RELEASES), "0.7.6")
        self.assertEqual(choose_version(["^0.8.0", "0.8.30"], RELEASES), "0.8.30")  # file + import pin
        self.assertIsNone(choose_version(["0.4.9"], RELEASES))
        self.assertIsNone(choose_version(["^0.8.0", "^0.5.0"], RELEASES))


class SourceText(unittest.TestCase):
    def test_comments_do_not_count(self):
        src = '// pragma solidity ^0.4.0;\n/* pragma solidity 0.5.0; */\npragma solidity ^0.8.0;\nstring s = "http://x//y";'
        self.assertEqual(find_pragmas(src), ["^0.8.0"])
        self.assertIn('"http://x//y"', strip_comments(src))
        self.assertEqual(strip_comments("a/*\n\n*/b").count("\n"), 2)  # line numbers kept

    def test_imports(self):
        src = 'import "./A.sol";\nimport {B} from "../B.sol";\nimport * as C from "@oz/C.sol";\nimport "./D.sol" as D;'
        self.assertEqual(find_imports(src), ["./A.sol", "../B.sol", "@oz/C.sol", "./D.sol"])

    def test_collect_follows_local_imports(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "lib", "oz"))
            with open(os.path.join(d, "Main.sol"), "w") as f:
                f.write('pragma solidity ^0.8.0;\nimport "./Lib.sol";\nimport "oz/Token.sol";\nimport "./Missing.sol";')
            with open(os.path.join(d, "Lib.sol"), "w") as f:
                f.write('pragma solidity 0.8.30;\nimport "./Main.sol";')  # cycle must not loop
            with open(os.path.join(d, "lib", "oz", "Token.sol"), "w") as f:
                f.write("pragma solidity >=0.8.20;")
            prag, missing = collect_pragmas(os.path.join(d, "Main.sol"), d)
            self.assertEqual(prag, ["^0.8.0", "0.8.30", ">=0.8.20"])
            self.assertEqual(missing, ["./Missing.sol"])
            self.assertEqual(choose_version(prag, RELEASES), "0.8.30")


if __name__ == "__main__":
    unittest.main()
