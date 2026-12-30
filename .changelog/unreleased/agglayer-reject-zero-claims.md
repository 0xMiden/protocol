Fixed `bridge_in::claim` accepting claims whose scaled amount is zero, which spent the claim nullifier and emitted a MINT note that cannot be consumed.
