import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from soltriage.srcindex import SourceIndex  # noqa: E402

SRC = """pragma solidity ^0.8.0;
contract Bank {
    mapping(address => uint) b;
    string note = "not a { brace";
    modifier onlyOwner { _; }
    function withdraw() external {
        uint a = b[msg.sender];
        // } a brace in a comment
        (bool ok, ) = msg.sender.call{value: a}("");
        b[msg.sender] = 0;
    }
    function f(function(uint) internal returns (uint) g) internal { g(1); }
    receive() external payable {}
}
interface IToken { function transfer(address, uint) external returns (bool); }
contract Old {
    function () external payable { }
}
"""


class SourceIndexTests(unittest.TestCase):
    def setUp(self):
        self.ix = SourceIndex(SRC)

    def test_contracts(self):
        self.assertEqual([c[0] for c in self.ix.containers], ["Bank", "IToken", "Old"])

    def test_function_ranges(self):
        fn = self.ix.function_at(9)
        self.assertEqual((fn["contract"], fn["name"], fn["start"], fn["end"]), ("Bank", "withdraw", 6, 11))
        self.assertEqual(self.ix.function_at(5)["name"], "onlyOwner")
        self.assertEqual(self.ix.function_at(12)["name"], "f")
        self.assertEqual(self.ix.function_at(13)["name"], "receive")
        self.assertEqual(self.ix.function_at(17)["name"], "fallback")
        self.assertIsNone(self.ix.function_at(3))   # state variable
        self.assertIsNone(self.ix.function_at(15))  # interface declaration without body

    def test_snippet(self):
        sn = self.ix.snippet([9])
        self.assertEqual(sn["start"], 7)
        self.assertEqual(sn["highlight"], [9])
        self.assertIn("msg.sender.call", sn["lines"][2])


if __name__ == "__main__":
    unittest.main()
