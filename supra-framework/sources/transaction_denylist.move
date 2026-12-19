/// A governance-maintained list of accounts that may not sign transactions.
///
/// The transaction prologues in `transaction_validation` reject a transaction in which a denied
/// account is the sender, a secondary signer or the fee payer, and an automated transaction whose
/// task owner is denied. `multisig_account` rejects the execution of a multisig transaction for a
/// denied multisig account, and `account::create_authorized_signer` refuses to create a signer for
/// a denied offerer.
///
/// The list is changed only by governance, through `deny` and `allow`.
module supra_framework::transaction_denylist {
    use std::error;
    use std::vector;
    use supra_framework::event;
    use supra_framework::system_addresses;

    friend supra_framework::account;
    friend supra_framework::multisig_account;
    friend supra_framework::transaction_validation;

    /// The address is a framework-reserved, VM or core resources address, which cannot be denied.
    const ERESERVED_ADDRESS: u64 = 1;

    /// The accounts that may not sign transactions. Stored at `@supra_framework` and created by
    /// the first call to `deny`.
    struct DeniedAccounts has key {
        accounts: vector<address>,
    }

    #[event]
    /// Emitted when an account is added to the denylist.
    struct AccountDenied has drop, store {
        account: address,
    }

    #[event]
    /// Emitted when an account is removed from the denylist.
    struct AccountAllowed has drop, store {
        account: address,
    }

    /// Adds `accounts` to the denylist. Accounts already on it are skipped. Aborts, changing
    /// nothing, if any of `accounts` is a framework-reserved, VM or core resources address.
    public fun deny(supra_framework: &signer, accounts: vector<address>) acquires DeniedAccounts {
        system_addresses::assert_supra_framework(supra_framework);
        let n = vector::length(&accounts);
        let i = 0;
        while (i < n) {
            assert!(!is_reserved(*vector::borrow(&accounts, i)), error::invalid_argument(ERESERVED_ADDRESS));
            i = i + 1;
        };
        if (!exists<DeniedAccounts>(@supra_framework)) {
            move_to(supra_framework, DeniedAccounts { accounts: vector::empty() });
        };
        let denied = &mut borrow_global_mut<DeniedAccounts>(@supra_framework).accounts;
        let i = 0;
        while (i < n) {
            let account = *vector::borrow(&accounts, i);
            if (!vector::contains(denied, &account)) {
                vector::push_back(denied, account);
                event::emit(AccountDenied { account });
            };
            i = i + 1;
        };
    }

    /// Removes `accounts` from the denylist. Accounts not on it are skipped.
    public fun allow(supra_framework: &signer, accounts: vector<address>) acquires DeniedAccounts {
        system_addresses::assert_supra_framework(supra_framework);
        if (!exists<DeniedAccounts>(@supra_framework)) {
            return
        };
        let denied = &mut borrow_global_mut<DeniedAccounts>(@supra_framework).accounts;
        let n = vector::length(&accounts);
        let i = 0;
        while (i < n) {
            let account = *vector::borrow(&accounts, i);
            let (found, index) = vector::index_of(denied, &account);
            if (found) {
                vector::remove(denied, index);
                event::emit(AccountAllowed { account });
            };
            i = i + 1;
        };
    }

    /// Returns whether `addr` is on the denylist. Does not abort. Called from the transaction
    /// prologues, which run unmetered.
    public(friend) fun is_denied(addr: address): bool acquires DeniedAccounts {
        exists<DeniedAccounts>(@supra_framework)
            && vector::contains(&borrow_global<DeniedAccounts>(@supra_framework).accounts, &addr)
    }

    #[view]
    /// Returns the accounts on the denylist, in the order they were added.
    public fun denied_accounts(): vector<address> acquires DeniedAccounts {
        if (!exists<DeniedAccounts>(@supra_framework)) {
            return vector::empty()
        };
        borrow_global<DeniedAccounts>(@supra_framework).accounts
    }

    fun is_reserved(addr: address): bool {
        system_addresses::is_framework_reserved_address(addr)
            || system_addresses::is_reserved_address(addr)
            || system_addresses::is_core_resource_address(addr)
    }

    #[test_only]
    const DENIED_A: address = @0xA11CE;
    #[test_only]
    const DENIED_B: address = @0xB0B;

    #[test(supra_framework = @supra_framework)]
    fun test_deny_and_allow(supra_framework: &signer) acquires DeniedAccounts {
        deny(supra_framework, vector[DENIED_A, DENIED_B]);
        assert!(is_denied(DENIED_A), 0);
        assert!(is_denied(DENIED_B), 1);
        assert!(!is_denied(@0xCAFE), 2);
        assert!(denied_accounts() == vector[DENIED_A, DENIED_B], 3);

        allow(supra_framework, vector[DENIED_A]);
        assert!(!is_denied(DENIED_A), 4);
        assert!(is_denied(DENIED_B), 5);
        assert!(denied_accounts() == vector[DENIED_B], 6);
    }

    #[test(supra_framework = @supra_framework)]
    fun test_deny_and_allow_are_idempotent(supra_framework: &signer) acquires DeniedAccounts {
        deny(supra_framework, vector[DENIED_A, DENIED_A]);
        deny(supra_framework, vector[DENIED_A, DENIED_B]);
        assert!(denied_accounts() == vector[DENIED_A, DENIED_B], 0);

        allow(supra_framework, vector[DENIED_A, DENIED_A, @0xCAFE]);
        allow(supra_framework, vector[DENIED_A]);
        assert!(denied_accounts() == vector[DENIED_B], 1);
    }

    #[test(supra_framework = @supra_framework)]
    fun test_deny_emits_events_only_for_changes(supra_framework: &signer) acquires DeniedAccounts {
        deny(supra_framework, vector[DENIED_A]);
        deny(supra_framework, vector[DENIED_A, DENIED_B]);
        assert!(event::emitted_events<AccountDenied>() == vector[
            AccountDenied { account: DENIED_A },
            AccountDenied { account: DENIED_B },
        ], 0);

        allow(supra_framework, vector[DENIED_A, @0xCAFE]);
        assert!(event::emitted_events<AccountAllowed>() == vector[AccountAllowed { account: DENIED_A }], 1);
    }

    #[test(supra_framework = @supra_framework)]
    fun test_uninitialised_denylist_denies_nothing(supra_framework: &signer) acquires DeniedAccounts {
        assert!(!is_denied(DENIED_A), 0);
        assert!(denied_accounts() == vector[], 1);
        allow(supra_framework, vector[DENIED_A]);
        assert!(!exists<DeniedAccounts>(@supra_framework), 2);
    }

    #[test(account = @0xCAFE)]
    #[expected_failure(abort_code = 0x50003, location = supra_framework::system_addresses)]
    fun test_deny_by_non_framework_signer_is_refused(account: &signer) acquires DeniedAccounts {
        deny(account, vector[DENIED_A]);
    }

    #[test(account = @0xCAFE)]
    #[expected_failure(abort_code = 0x50003, location = supra_framework::system_addresses)]
    fun test_allow_by_non_framework_signer_is_refused(account: &signer) acquires DeniedAccounts {
        allow(account, vector[DENIED_A]);
    }

    #[test(supra_framework = @supra_framework)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_deny_framework_address_is_refused(supra_framework: &signer) acquires DeniedAccounts {
        deny(supra_framework, vector[DENIED_A, @supra_framework]);
    }

    #[test(supra_framework = @supra_framework)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_deny_framework_reserved_address_is_refused(supra_framework: &signer) acquires DeniedAccounts {
        deny(supra_framework, vector[@0xa]);
    }

    #[test(supra_framework = @supra_framework)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_deny_vm_address_is_refused(supra_framework: &signer) acquires DeniedAccounts {
        deny(supra_framework, vector[@vm_reserved]);
    }

    #[test(supra_framework = @supra_framework)]
    #[expected_failure(abort_code = 0x10001, location = Self)]
    fun test_deny_core_resources_address_is_refused(supra_framework: &signer) acquires DeniedAccounts {
        deny(supra_framework, vector[@core_resources]);
    }
}
