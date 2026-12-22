// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @notice Deliberately vulnerable. Do not deploy.
contract Lottery {
    address[] public players;
    uint256 public endTime;

    constructor() {
        endTime = block.timestamp + 1 days;
    }

    function enter() external payable {
        require(msg.value == 0.1 ether, "ticket is 0.1 ether");
        require(block.timestamp < endTime, "closed");
        players.push(msg.sender);
    }

    // Predictable randomness: miners and other contracts can compute this value.
    function draw() external {
        require(block.timestamp >= endTime, "still open");
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % players.length;
        payable(players[index]).transfer(address(this).balance);
        delete players;
        endTime = block.timestamp + 1 days;
    }
}
