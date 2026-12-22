// SPDX-License-Identifier: MIT
pragma solidity ^0.5.0;

/// @notice Deliberately vulnerable, written for an old compiler. Do not deploy.
contract LegacyWallet {
    address public owner;
    mapping(address => uint256) public credit;

    constructor() public {
        owner = msg.sender;
    }

    // Authorization through tx.origin: a contract the owner calls can act as the owner.
    function transferOwnership(address newOwner) public {
        require(tx.origin == owner);
        owner = newOwner;
    }

    // Integer overflow: Solidity 0.5 does not check arithmetic.
    function addCredit(uint256 amount) public {
        credit[msg.sender] += amount;
    }

    // Anyone can send the contract's Ether to any address.
    function sweep(address payable to) public payable {
        to.transfer(address(this).balance);
    }
}
