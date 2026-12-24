[BREAKING] `TransactionMastStore::new` now returns an empty store, so users that need error messages from default packages must load them with `TransactionMastStore::insert_package`.
Added `MockTransactionBuilder::load_package`, and `MockChain` now registers the code of the standard account components, AggLayer and xUSDC at genesis.
