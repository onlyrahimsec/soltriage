// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice This file does not compile on purpose: `deposit` is never declared.
/// The old scanner reported "No vulnerabilities" for files like this. SolTriage reports the compile error instead.
contract BrokenVault {
    mapping(address => uint256) public balances;

    receive() external payable {
        deposit();
    }
}
