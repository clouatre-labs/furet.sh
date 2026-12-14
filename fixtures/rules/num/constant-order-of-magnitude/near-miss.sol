// SPDX-License-Identifier: Apache-2.0
// Near-miss fixture: token context present, but the literal is a plausible
// mid-range magnitude, so nothing is suspicious.

uint256 public supplyCap = 50000000000;
uint8 public decimals = 18;
uint256 small = 42; // wei
