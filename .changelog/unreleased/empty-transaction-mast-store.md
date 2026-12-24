[BREAKING] `TransactionMastStore::new` now returns an empty store, so users that need error messages from default packages must load them with `TransactionMastStore::insert_package`.
Added `MockTransactionBuilder::load_package`, and `MockChain` now registers the code of the standard account components, AggLayer and xUSDC at genesis.
[BREAKING] Mock transactions in `miden-testing` now show error messages from default packages only if the environment variable `MIDEN_TESTING_DEBUG=1` is set or `MockTransactionBuilder::load_default_packages` is called.
