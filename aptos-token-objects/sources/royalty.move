/// This defines an object-based Royalty. The royalty can be applied to either a collection or a
/// token. Applications should read the royalty from the token, as it will read the appropriate
/// royalty.
module aptos_token_objects::royalty {
    use std::error;
    use std::option::{Self, Option};
    use supra_framework::event;
    use supra_framework::object::{Self, ConstructorRef, ExtendRef, Object};

    friend aptos_token_objects::token;

    /// Royalty does not exist
    const EROYALTY_DOES_NOT_EXIST: u64 = 1;
    /// The royalty cannot be greater than 100%
    const EROYALTY_EXCEEDS_MAXIMUM: u64 = 2;
    /// The royalty denominator cannot be 0
    const EROYALTY_DENOMINATOR_IS_ZERO: u64 = 3;

    #[resource_group_member(group = supra_framework::object::ObjectGroup)]
    /// The royalty of a token within this collection
    ///
    /// Royalties are optional for a collection.  Royalty percentage is calculated
    /// by (numerator / denominator) * 100%
    struct Royalty has copy, drop, key {
        numerator: u64,
        denominator: u64,
        /// The recipient of royalty payments. See the `shared_account` for how to handle multiple
        /// creators.
        payee_address: address,
    }

    /// This enables creating or overwriting a `MutatorRef`.
    struct MutatorRef has drop, store {
        inner: ExtendRef,
    }

    #[event]
    /// Emitted when `update` sets the royalty of `object`. The `old_*` fields are `none` when the
    /// object had no royalty.
    struct RoyaltyUpdate has drop, store {
        object: address,
        old_numerator: Option<u64>,
        old_denominator: Option<u64>,
        old_payee_address: Option<address>,
        new_numerator: u64,
        new_denominator: u64,
        new_payee_address: address,
    }

    /// Add a royalty, given a ConstructorRef.
    public fun init(ref: &ConstructorRef, royalty: Royalty) {
        let signer = object::generate_signer(ref);
        move_to(&signer, royalty);
    }

    /// Set the royalty if it does not exist, replace it otherwise.
    public fun update(mutator_ref: &MutatorRef, royalty: Royalty) acquires Royalty {
        let addr = object::address_from_extend_ref(&mutator_ref.inner);
        let (old_numerator, old_denominator, old_payee_address) = if (exists<Royalty>(addr)) {
            let Royalty { numerator, denominator, payee_address } = move_from<Royalty>(addr);
            (option::some(numerator), option::some(denominator), option::some(payee_address))
        } else {
            (option::none(), option::none(), option::none())
        };

        event::emit(RoyaltyUpdate {
            object: addr,
            old_numerator,
            old_denominator,
            old_payee_address,
            new_numerator: royalty.numerator,
            new_denominator: royalty.denominator,
            new_payee_address: royalty.payee_address,
        });

        let signer = object::generate_signer_for_extending(&mutator_ref.inner);
        move_to(&signer, royalty);
    }

    /// Creates a new royalty, verifying that it is a valid percentage
    public fun create(numerator: u64, denominator: u64, payee_address: address): Royalty {
        assert!(denominator != 0, error::out_of_range(EROYALTY_DENOMINATOR_IS_ZERO));
        assert!(numerator <= denominator, error::out_of_range(EROYALTY_EXCEEDS_MAXIMUM));

        Royalty { numerator, denominator, payee_address }
    }

    public fun generate_mutator_ref(ref: ExtendRef): MutatorRef {
        MutatorRef { inner: ref }
    }

    public fun exists_at(addr: address): bool {
        exists<Royalty>(addr)
    }

    public(friend) fun delete(addr: address) acquires Royalty {
        assert!(exists<Royalty>(addr), error::not_found(EROYALTY_DOES_NOT_EXIST));
        move_from<Royalty>(addr);
    }

    // Accessors
    public fun get<T: key>(maybe_royalty: Object<T>): Option<Royalty> acquires Royalty {
        let obj_addr = object::object_address(&maybe_royalty);
        if (exists<Royalty>(obj_addr)) {
            option::some(*borrow_global<Royalty>(obj_addr))
        } else {
            option::none()
        }
    }

    public fun denominator(royalty: &Royalty): u64 {
        royalty.denominator
    }

    public fun numerator(royalty: &Royalty): u64 {
        royalty.numerator
    }

    public fun payee_address(royalty: &Royalty): address {
        royalty.payee_address
    }

    #[test(creator = @0x123)]
    fun test_none(creator: &signer) acquires Royalty {
        let constructor_ref = object::create_named_object(creator, b"");
        let object = object::object_from_constructor_ref<object::ObjectCore>(&constructor_ref);
        assert!(option::none() == get(object), 0);
    }

    #[test(creator = @0x123)]
    fun test_init_and_update(creator: &signer) acquires Royalty {
        let constructor_ref = object::create_named_object(creator, b"");
        let object = object::object_from_constructor_ref<object::ObjectCore>(&constructor_ref);
        let init_royalty = create(1, 2, @0x123);
        init(&constructor_ref, init_royalty);
        assert!(option::some(init_royalty) == get(object), 0);
        assert!(numerator(&init_royalty) == 1, 1);
        assert!(denominator(&init_royalty) == 2, 2);
        assert!(payee_address(&init_royalty) == @0x123, 3);

        let mutator_ref = generate_mutator_ref(object::generate_extend_ref(&constructor_ref));
        let update_royalty = create(2, 5, @0x456);
        update(&mutator_ref, update_royalty);
        assert!(option::some(update_royalty) == get(object), 4);
        assert!(numerator(&update_royalty) == 2, 5);
        assert!(denominator(&update_royalty) == 5, 6);
        assert!(payee_address(&update_royalty) == @0x456, 7);
        assert!(
            event::emitted_events<RoyaltyUpdate>() == vector[
                RoyaltyUpdate {
                    object: object::object_address(&object),
                    old_numerator: option::some(1),
                    old_denominator: option::some(2),
                    old_payee_address: option::some(@0x123),
                    new_numerator: 2,
                    new_denominator: 5,
                    new_payee_address: @0x456,
                }
            ],
            8
        );
    }

    #[test(creator = @0x123)]
    fun test_update_only(creator: &signer) acquires Royalty {
        let constructor_ref = object::create_named_object(creator, b"");
        let object = object::object_from_constructor_ref<object::ObjectCore>(&constructor_ref);
        assert!(option::none() == get(object), 0);

        let mutator_ref = generate_mutator_ref(object::generate_extend_ref(&constructor_ref));
        let update_royalty = create(1, 5, @0x123);
        update(&mutator_ref, update_royalty);
        assert!(option::some(update_royalty) == get(object), 1);
        assert!(
            event::emitted_events<RoyaltyUpdate>() == vector[
                RoyaltyUpdate {
                    object: object::object_address(&object),
                    old_numerator: option::none(),
                    old_denominator: option::none(),
                    old_payee_address: option::none(),
                    new_numerator: 1,
                    new_denominator: 5,
                    new_payee_address: @0x123,
                }
            ],
            2
        );
    }

    #[test]
    #[expected_failure(abort_code = 0x60001, location = Self)]
    fun test_does_not_exist() acquires Royalty {
        delete(@0x1);
    }

    #[test]
    #[expected_failure(abort_code = 0x20002, location = Self)]
    fun test_exceeds_maximum() {
        create(6, 5, @0x1);
    }

    #[test]
    #[expected_failure(abort_code = 0x20003, location = Self)]
    fun test_invalid_denominator() {
        create(6, 0, @0x1);
    }
}
