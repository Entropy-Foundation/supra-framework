/// This module defines structs and methods to initialize the gas schedule, which dictates how much
/// it costs to execute Move on the network.
module supra_framework::gas_schedule {
    use std::bcs;
    use std::error;
    use std::string::{Self, String};
    use std::vector;
    use aptos_std::aptos_hash;
    use supra_framework::chain_status;
    use supra_framework::config_buffer;

    use supra_framework::reconfiguration;
    use supra_framework::system_addresses;
    use supra_framework::util::from_bytes;
    use supra_framework::storage_gas::StorageGasConfig;
    use supra_framework::storage_gas;
    #[test_only]
    use std::bcs::to_bytes;

    friend supra_framework::automation_registry;
    friend supra_framework::genesis;
    friend supra_framework::reconfiguration_with_dkg;

    /// The provided gas schedule bytes are empty or invalid
    const EINVALID_GAS_SCHEDULE: u64 = 1;
    const EINVALID_GAS_FEATURE_VERSION: u64 = 2;
    const EINVALID_GAS_SCHEDULE_HASH: u64 = 3;
    /// The published gas schedule does not contain an entry that is read from it.
    const EGAS_SCHEDULE_ENTRY_NOT_FOUND: u64 = 12;

    /// The keys of the entries `min_gas_units_and_price` reads.
    const TXN_MIN_TRANSACTION_GAS_UNITS_KEY: vector<u8> = b"txn.min_transaction_gas_units";
    const TXN_LARGE_TRANSACTION_CUTOFF_KEY: vector<u8> = b"txn.large_transaction_cutoff";
    const TXN_INTRINSIC_GAS_PER_BYTE_KEY: vector<u8> = b"txn.intrinsic_gas_per_byte";
    const TXN_GAS_UNIT_SCALING_FACTOR_KEY: vector<u8> = b"txn.gas_unit_scaling_factor";
    const TXN_MIN_PRICE_PER_GAS_UNIT_KEY: vector<u8> = b"txn.min_price_per_gas_unit";

    const MAX_U64: u128 = 18446744073709551615;

    struct GasEntry has store, copy, drop {
        key: String,
        val: u64,
    }

    struct GasSchedule has key, copy, drop {
        entries: vector<GasEntry>
    }

    struct GasScheduleV2 has key, copy, drop, store {
        feature_version: u64,
        entries: vector<GasEntry>,
    }

    /// Only called during genesis.
    public(friend) fun initialize(supra_framework: &signer, gas_schedule_blob: vector<u8>) {
        system_addresses::assert_supra_framework(supra_framework);
        assert!(!vector::is_empty(&gas_schedule_blob), error::invalid_argument(EINVALID_GAS_SCHEDULE));

        // TODO(Gas): check if gas schedule is consistent
        let gas_schedule: GasScheduleV2 = from_bytes(gas_schedule_blob);
        move_to<GasScheduleV2>(supra_framework, gas_schedule);
    }

    /// Deprecated by `set_for_next_epoch()`.
    ///
    /// WARNING: calling this while randomness is enabled will trigger a new epoch without randomness!
    ///
    /// TODO: update all the tests that reference this function, then disable this function.
    public fun set_gas_schedule(supra_framework: &signer, gas_schedule_blob: vector<u8>) acquires GasSchedule, GasScheduleV2 {
        system_addresses::assert_supra_framework(supra_framework);
        assert!(!vector::is_empty(&gas_schedule_blob), error::invalid_argument(EINVALID_GAS_SCHEDULE));
        chain_status::assert_genesis();

        if (exists<GasScheduleV2>(@supra_framework)) {
            let gas_schedule = borrow_global_mut<GasScheduleV2>(@supra_framework);
            let new_gas_schedule: GasScheduleV2 = from_bytes(gas_schedule_blob);
            assert!(new_gas_schedule.feature_version >= gas_schedule.feature_version,
                error::invalid_argument(EINVALID_GAS_FEATURE_VERSION));
            // TODO(Gas): check if gas schedule is consistent
            *gas_schedule = new_gas_schedule;
        }
        else {
            if (exists<GasSchedule>(@supra_framework)) {
                _ = move_from<GasSchedule>(@supra_framework);
            };
            let new_gas_schedule: GasScheduleV2 = from_bytes(gas_schedule_blob);
            // TODO(Gas): check if gas schedule is consistent
            move_to<GasScheduleV2>(supra_framework, new_gas_schedule);
        };

        // Need to trigger reconfiguration so validator nodes can sync on the updated gas schedule.
        reconfiguration::reconfigure();
    }

    /// Set the gas schedule for the next epoch, typically called by on-chain governance.
    /// Abort if the version of the given schedule is lower than the current version.
    ///
    /// Example usage:
    /// ```
    /// supra_framework::gas_schedule::set_for_next_epoch(&framework_signer, some_gas_schedule_blob);
    /// supra_framework::supra_governance::reconfigure(&framework_signer);
    /// ```
    public fun set_for_next_epoch(supra_framework: &signer, gas_schedule_blob: vector<u8>) acquires GasScheduleV2 {
        system_addresses::assert_supra_framework(supra_framework);
        assert!(!vector::is_empty(&gas_schedule_blob), error::invalid_argument(EINVALID_GAS_SCHEDULE));
        let new_gas_schedule: GasScheduleV2 = from_bytes(gas_schedule_blob);
        if (exists<GasScheduleV2>(@supra_framework)) {
            let cur_gas_schedule = borrow_global<GasScheduleV2>(@supra_framework);
            assert!(
                new_gas_schedule.feature_version >= cur_gas_schedule.feature_version,
                error::invalid_argument(EINVALID_GAS_FEATURE_VERSION)
            );
        };
        config_buffer::upsert(new_gas_schedule);
    }

    /// Set the gas schedule for the next epoch, typically called by on-chain governance.
    /// Abort if the version of the given schedule is lower than the current version.
    /// Require a hash of the old gas schedule to be provided and will abort if the hashes mismatch.
    public fun set_for_next_epoch_check_hash(
        supra_framework: &signer,
        old_gas_schedule_hash: vector<u8>,
        new_gas_schedule_blob: vector<u8>
    ) acquires GasScheduleV2 {
        system_addresses::assert_supra_framework(supra_framework);
        assert!(!vector::is_empty(&new_gas_schedule_blob), error::invalid_argument(EINVALID_GAS_SCHEDULE));

        let new_gas_schedule: GasScheduleV2 = from_bytes(new_gas_schedule_blob);
        if (exists<GasScheduleV2>(@supra_framework)) {
            let cur_gas_schedule = borrow_global<GasScheduleV2>(@supra_framework);
            assert!(
                new_gas_schedule.feature_version >= cur_gas_schedule.feature_version,
                error::invalid_argument(EINVALID_GAS_FEATURE_VERSION)
            );
            let cur_gas_schedule_bytes = bcs::to_bytes(cur_gas_schedule);
            let cur_gas_schedule_hash = aptos_hash::sha3_512(cur_gas_schedule_bytes);
            assert!(
                cur_gas_schedule_hash == old_gas_schedule_hash,
                error::invalid_argument(EINVALID_GAS_SCHEDULE_HASH)
            );
        };

        config_buffer::upsert(new_gas_schedule);
    }

    /// Only used in reconfigurations to apply the pending `GasScheduleV2`, if there is any.
    public(friend) fun on_new_epoch(framework: &signer) acquires GasScheduleV2 {
        system_addresses::assert_supra_framework(framework);
        if (config_buffer::does_exist<GasScheduleV2>()) {
            let new_gas_schedule = config_buffer::extract_v2<GasScheduleV2>();
            if (exists<GasScheduleV2>(@supra_framework)) {
                *borrow_global_mut<GasScheduleV2>(@supra_framework) = new_gas_schedule;
            } else {
                move_to(framework, new_gas_schedule);
            }
        }
    }

    /// The least `max_gas_amount`, in gas units, and the least gas unit price the VM accepts for a transaction of
    /// `transaction_size` bytes that is neither keyless nor sponsored, by the gas schedule in force.
    ///
    /// The gas units are the intrinsic gas of the transaction. The arithmetic is that of the VM, which computes in
    /// saturating `u64` and rounds up to whole gas units: `calculate_intrinsic_gas` in `aptos-gas-schedule` and
    /// `check_gas_for_parameters` in `aptos-vm`. A change there must be made here too.
    ///
    /// The entries are read in one pass that ends when all are found, because a gas schedule is not necessarily
    /// sorted by key. Each key occurs at most once.
    ///
    /// Aborts with `EGAS_SCHEDULE_ENTRY_NOT_FOUND` if an entry is missing, so it must not be called from a cycle
    /// transition of the automation registry, which must not abort.
    public(friend) fun min_gas_units_and_price(transaction_size: u64): (u64, u64) acquires GasScheduleV2 {
        let min_gas_key = string::utf8(TXN_MIN_TRANSACTION_GAS_UNITS_KEY);
        let cutoff_key = string::utf8(TXN_LARGE_TRANSACTION_CUTOFF_KEY);
        let gas_per_byte_key = string::utf8(TXN_INTRINSIC_GAS_PER_BYTE_KEY);
        let scaling_factor_key = string::utf8(TXN_GAS_UNIT_SCALING_FACTOR_KEY);
        let min_price_key = string::utf8(TXN_MIN_PRICE_PER_GAS_UNIT_KEY);
        let (min_gas, cutoff, gas_per_byte, scaling_factor, min_price) = (0, 0, 0, 0, 0);

        let entries = &borrow_global<GasScheduleV2>(@supra_framework).entries;
        let entry_count = vector::length(entries);
        let missing = 5;
        let i = 0;
        while (missing > 0) {
            assert!(i < entry_count, error::invalid_state(EGAS_SCHEDULE_ENTRY_NOT_FOUND));
            let entry = vector::borrow(entries, i);
            let key = &entry.key;
            if (key == &min_gas_key) {
                min_gas = entry.val;
                missing = missing - 1;
            } else if (key == &cutoff_key) {
                cutoff = entry.val;
                missing = missing - 1;
            } else if (key == &gas_per_byte_key) {
                gas_per_byte = entry.val;
                missing = missing - 1;
            } else if (key == &scaling_factor_key) {
                scaling_factor = entry.val;
                missing = missing - 1;
            } else if (key == &min_price_key) {
                min_price = entry.val;
                missing = missing - 1;
            };
            i = i + 1;
        };

        let excess = if (transaction_size > cutoff) { transaction_size - cutoff } else { 0 };
        // The sum cannot overflow a u128. Capping it once gives the VM's result, which caps the product and the sum.
        let intrinsic_gas = (min_gas as u128) + (gas_per_byte as u128) * (excess as u128);
        if (intrinsic_gas > MAX_U64) {
            intrinsic_gas = MAX_U64;
        };
        // The VM reads a scaling factor of 0 as 1.
        let scaling_factor = if (scaling_factor == 0) { 1 } else { (scaling_factor as u128) };
        // Rounded up, without the overflow of adding the divisor first.
        let min_gas_units = intrinsic_gas / scaling_factor;
        if (intrinsic_gas % scaling_factor != 0) {
            min_gas_units = min_gas_units + 1;
        };
        ((min_gas_units as u64), min_price)
    }

    public fun set_storage_gas_config(supra_framework: &signer, config: StorageGasConfig) {
        storage_gas::set_config(supra_framework, config);
        // Need to trigger reconfiguration so the VM is guaranteed to load the new gas fee starting from the next
        // transaction.
        reconfiguration::reconfigure();
    }

    public fun set_storage_gas_config_for_next_epoch(supra_framework: &signer, config: StorageGasConfig) {
        storage_gas::set_config(supra_framework, config);
    }

    #[test(fx = @0x1)]
    #[expected_failure(abort_code=0x010002, location = Self)]
    fun set_for_next_epoch_should_abort_if_gas_version_is_too_old(fx: signer) acquires GasScheduleV2 {
        // Setup.
        let old_gas_schedule = GasScheduleV2 {
            feature_version: 1000,
            entries: vector[],
        };
        move_to(&fx, old_gas_schedule);

        // Setting an older version should not work.
        let new_gas_schedule = GasScheduleV2 {
            feature_version: 999,
            entries: vector[],
        };
        let new_bytes = to_bytes(&new_gas_schedule);
        set_for_next_epoch(&fx, new_bytes);
    }

    #[test_only]
    /// Publishes a gas schedule with the entries `min_gas_units_and_price` reads, in an order that is not sorted and
    /// with an entry between them that it does not read.
    public fun set_txn_minimums_for_test(
        supra_framework: &signer,
        min_transaction_gas_units: u64,
        large_transaction_cutoff: u64,
        intrinsic_gas_per_byte: u64,
        gas_unit_scaling_factor: u64,
        min_price_per_gas_unit: u64,
    ) acquires GasScheduleV2 {
        publish_entries_for_test(supra_framework, vector[
            GasEntry { key: string::utf8(TXN_MIN_TRANSACTION_GAS_UNITS_KEY), val: min_transaction_gas_units },
            GasEntry { key: string::utf8(TXN_LARGE_TRANSACTION_CUTOFF_KEY), val: large_transaction_cutoff },
            GasEntry { key: string::utf8(TXN_INTRINSIC_GAS_PER_BYTE_KEY), val: intrinsic_gas_per_byte },
            GasEntry { key: string::utf8(b"txn.maximum_number_of_gas_units"), val: 2_000_000 },
            GasEntry { key: string::utf8(TXN_MIN_PRICE_PER_GAS_UNIT_KEY), val: min_price_per_gas_unit },
            GasEntry { key: string::utf8(TXN_GAS_UNIT_SCALING_FACTOR_KEY), val: gas_unit_scaling_factor },
        ]);
    }

    #[test_only]
    fun publish_entries_for_test(supra_framework: &signer, entries: vector<GasEntry>) acquires GasScheduleV2 {
        let gas_schedule = GasScheduleV2 { feature_version: 26, entries };
        if (exists<GasScheduleV2>(@supra_framework)) {
            *borrow_global_mut<GasScheduleV2>(@supra_framework) = gas_schedule;
        } else {
            move_to(supra_framework, gas_schedule);
        }
    }

    #[test_only]
    fun assert_min_gas_units(transaction_size: u64, expected: u64) acquires GasScheduleV2 {
        let (min_gas_units, _) = min_gas_units_and_price(transaction_size);
        assert!(min_gas_units == expected, min_gas_units);
    }

    // With the values of the live schedules: the flat minimum up to the cutoff, a price per byte above it, and each
    // started gas unit counted whole.
    #[test(fx = @0x1)]
    fun min_gas_units_and_price_follow_the_schedule(fx: signer) acquires GasScheduleV2 {
        set_txn_minimums_for_test(&fx, 2_760_000, 600, 1_158, 1_000_000, 100_000);
        let (min_gas_units, min_price) = min_gas_units_and_price(0);
        assert!(min_gas_units == 3, 1);
        assert!(min_price == 100_000, 2);
        assert_min_gas_units(600, 3);
        // 2,760,000 + 207 * 1,158 = 2,999,706
        assert_min_gas_units(807, 3);
        // 2,760,000 + 208 * 1,158 = 3,000,864
        assert_min_gas_units(808, 4);
        // 2,760,000 + 64,936 * 1,158 = 77,955,888
        assert_min_gas_units(65_536, 78);
    }

    #[test(fx = @0x1)]
    fun min_gas_units_are_exact_when_they_divide_evenly(fx: signer) acquires GasScheduleV2 {
        set_txn_minimums_for_test(&fx, 3_000_000, 600, 1_000_000, 1_000_000, 0);
        assert_min_gas_units(600, 3);
        assert_min_gas_units(601, 4);
    }

    #[test(fx = @0x1)]
    fun min_gas_units_with_extreme_entries(fx: signer) acquires GasScheduleV2 {
        let max = (MAX_U64 as u64);
        set_txn_minimums_for_test(&fx, max, 0, max, 1, 0);
        assert_min_gas_units(max, max);
        set_txn_minimums_for_test(&fx, 5, 600, 1, 0, 0);
        assert_min_gas_units(0, 5);
    }

    #[test(fx = @0x1)]
    #[expected_failure(abort_code = 0x3000c, location = Self)]
    fun min_gas_units_and_price_abort_when_an_entry_is_missing(fx: signer) acquires GasScheduleV2 {
        publish_entries_for_test(&fx, vector[
            GasEntry { key: string::utf8(TXN_MIN_TRANSACTION_GAS_UNITS_KEY), val: 2_760_000 },
            GasEntry { key: string::utf8(TXN_LARGE_TRANSACTION_CUTOFF_KEY), val: 600 },
            GasEntry { key: string::utf8(TXN_INTRINSIC_GAS_PER_BYTE_KEY), val: 1_158 },
            GasEntry { key: string::utf8(TXN_GAS_UNIT_SCALING_FACTOR_KEY), val: 1_000_000 },
        ]);
        min_gas_units_and_price(0);
    }
}
