Fixed `StandardNote::is_consumable` for `P2IDE` notes: the reclaimer can never consume a note without a reclaim height, and a target that is also the reclaimer does not wait for the reclaim height.
