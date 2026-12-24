// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// Contract auditor that accepts every signature, so that tests need no key
contract Auditor {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return this.isValidSignature.selector;
    }
}

contract Feed {
    int256 private answer = 100;
    uint256 private updatedAt = block.timestamp;

    function decimals() external pure returns (uint8) {
        return 2;
    }

    function set(int256 answer_) external {
        answer = answer_;
        updatedAt = block.timestamp;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (1, answer, updatedAt, updatedAt, 1);
    }
}
