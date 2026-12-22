// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @notice Deliberately vulnerable. Do not deploy. Used to show SolTriage merging Slither and Mythril alerts.
contract VulnerableBank {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // Reentrancy: Ether is sent before the balance is set to zero.
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");

        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "transfer failed");

        balances[msg.sender] = 0;
    }

    // Unchecked send: the return value of send() is ignored.
    function payout(address payable to) external payable {
        to.send(msg.value);
    }

    // Unprotected selfdestruct: anyone can call it and take the balance.
    function close() external {
        selfdestruct(payable(msg.sender));
    }
}
