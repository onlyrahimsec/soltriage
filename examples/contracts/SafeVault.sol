// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice The fixed version of VulnerableBank: checks-effects-interactions plus a reentrancy lock.
contract SafeVault {
    mapping(address => uint256) public balances;
    bool private locked;

    error NothingToWithdraw();
    error TransferFailed();

    modifier nonReentrant() {
        require(!locked, "reentrant call");
        locked = true;
        _;
        locked = false;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        balances[msg.sender] = 0;
        (bool sent, ) = msg.sender.call{value: amount}("");
        if (!sent) revert TransferFailed();
    }
}
