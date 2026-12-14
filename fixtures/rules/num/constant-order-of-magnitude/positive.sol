// SPDX-License-Identifier: Apache-2.0
// Positive fixture: a tiny wei-scale gas floor and an absurd 1e35-scale
// literal, both next to a decimals declaration.

uint8 public decimals = 18;
uint256 public gasFloor = 5000000;
uint256 public absurd = 100000000000000000000000000000000000;
