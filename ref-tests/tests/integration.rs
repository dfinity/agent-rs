#![cfg(unix)] // pocket-ic
//! In this file, please mark all tests that require a running ic-ref as ignored.
//!
//! Contrary to ic-ref.rs, these tests are not meant to match any other tests. They're
//! integration tests with a running IC-Ref.
use candid::CandidType;
use ic_agent::{
    agent::{Envelope, EnvelopeContent, RejectCode, RejectResponse},
    export::Principal,
    AgentError, Identity,
};
use ic_certification::Label;
use ic_utils::{
    call::{AsyncCall, SyncCall},
    interfaces::{
        management_canister::builders::{CanisterInstallMode, CanisterSettings},
        WalletCanister,
    },
    Argument, Canister,
};
use ref_tests::{
    create_agent, create_basic_identity, create_universal_canister, create_wallet_canister,
    get_wallet_wasm, universal_canister::payload, with_universal_canister, with_wallet_canister,
};
use serde::Serialize;
use std::{
    borrow::Cow,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[tokio::test]
async fn wait_signed() {
    with_universal_canister(async move |_, mut agent, canister_id| {
        fn serialized_bytes(envelope: Envelope) -> Vec<u8> {
            let mut serialized_bytes = Vec::new();
            let mut serializer = serde_cbor_2::Serializer::new(&mut serialized_bytes);
            serializer.self_describe().unwrap();
            envelope.serialize(&mut serializer).unwrap();
            serialized_bytes
        }

        let arg = payload().reply_data(b"hello").build();
        let ingress_expiry = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            + Duration::from_secs(120))
        .as_nanos() as u64;

        let agent_identity = Arc::new(create_basic_identity());
        agent.set_arc_identity(agent_identity.clone());

        let call_envelope_content = EnvelopeContent::Call {
            sender: agent.get_principal().unwrap(),
            arg: arg.clone(),
            ingress_expiry,
            nonce: None,
            canister_id,
            method_name: "update".to_string(),
            sender_info: None,
        };

        let call_request_id = call_envelope_content.to_request_id();
        let call_signature = agent_identity.sign(&call_envelope_content).unwrap();

        let call_envelope = Envelope {
            content: Cow::Borrowed(&call_envelope_content),
            sender_pubkey: call_signature.public_key,
            sender_sig: call_signature.signature,
            sender_delegation: call_signature.delegations,
        };

        let call_envelope_serialized = serialized_bytes(call_envelope);

        agent
            .update_signed(canister_id, call_envelope_serialized)
            .await
            .unwrap();

        let paths: Vec<Vec<Label>> = vec![vec![
            "request_status".into(),
            call_request_id.to_vec().into(),
        ]];
        let read_state_envelope_content = EnvelopeContent::ReadState {
            sender: agent.get_principal().unwrap(),
            paths,
            ingress_expiry,
        };

        let read_signature = agent_identity.sign(&read_state_envelope_content).unwrap();

        let read_state_envelope = Envelope {
            content: Cow::Borrowed(&read_state_envelope_content),
            sender_pubkey: read_signature.public_key,
            sender_sig: read_signature.signature,
            sender_delegation: read_signature.delegations,
        };

        let read_envelope_serialized = serialized_bytes(read_state_envelope);

        let (result, _) = agent
            .wait_signed(&call_request_id, canister_id, read_envelope_serialized)
            .await
            .unwrap();

        assert_eq!(result.as_slice(), b"hello");

        Ok(())
    })
    .await
}

#[tokio::test]
async fn canister_query() {
    with_universal_canister(async move |_, agent, canister_id| {
        let universal = Canister::builder()
            .with_canister_id(canister_id)
            .with_agent(&agent)
            .build()?;

        let arg = payload().reply_data(b"hello").build();

        let out = universal
            .query("query")
            .with_arg_raw(arg)
            .build::<()>()
            .call_raw()
            .await?;

        assert_eq!(out, b"hello");

        Ok(())
    })
    .await
}

#[tokio::test]
async fn canister_reject_call() {
    // try to call a wallet method, but on the universal canister.
    // this lets us look up the reject code and reject message in the certificate.
    with_universal_canister(async move |pic, agent, wallet_id| {
        let alice = WalletCanister::create(&agent, wallet_id).await?;
        let bob = WalletCanister::create(&agent, create_wallet_canister(pic, &agent, None).await?)
            .await?;

        let result = alice.wallet_send(*bob.canister_id(), 1_000_000).await;

        assert!(
            matches!(
                &result,
                Err(AgentError::CertifiedReject { reject: RejectResponse {
                    reject_code: RejectCode::CanisterError,
                    reject_message,
                    error_code: Some(error_code),
                    ..
                }, .. }) if reject_message.contains(&format!(
                    "Canister {}: Canister has no update method 'wallet_send'",
                    alice.canister_id()
                )) && error_code == "IC0536"
            ),
            "wrong error: {result:?}"
        );

        Ok(())
    })
    .await
}

#[tokio::test]
async fn read_state_canister() {
    with_universal_canister(async move |_, agent, canister_id| {
        let blob = agent
            .read_state_canister_info(canister_id, "module_hash")
            .await?;
        assert_eq!(blob.len(), 32);
        let controllers = agent.read_state_canister_controllers(canister_id).await?;
        assert_eq!(controllers.len(), 1);
        let hash = agent.read_state_canister_module_hash(canister_id).await?;
        assert_eq!(hash.len(), 32);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn wallet_canister_forward() {
    with_wallet_canister(None, async move |pic, agent, wallet_id| {
        let wallet = WalletCanister::create(&agent, wallet_id).await?;

        let universal_id = create_universal_canister(pic, &agent).await?;

        // Perform an "echo" call through the wallet canister.
        // We encode the result in DIDL to decode it on the other side (would normally get
        // a Vec<u8>).
        let arg = payload()
            .reply_data(b"DIDL\0\x01\x71\x0bHello World")
            .build();

        let args = Argument::from_raw(arg);

        let (result,): (String,) = wallet
            .call(universal_id, "update", args, 0)
            .call_and_wait()
            .await
            .unwrap();

        assert_eq!(result, "Hello World");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn wallet_canister_create_and_install() {
    with_wallet_canister(
        Some(1_000_000_000_000_000),
        async move |_, agent, wallet_id| {
            let wallet = WalletCanister::create(&agent, wallet_id).await?;

            let create_result = wallet
                .wallet_create_canister(200_000_000_000_000, None, None, None, None)
                .await?;

            #[derive(CandidType)]
            struct CanisterInstall {
                mode: CanisterInstallMode,
                canister_id: Principal,
                wasm_module: Vec<u8>,
                arg: Vec<u8>,
            }

            let install_config = CanisterInstall {
                mode: CanisterInstallMode::Install,
                canister_id: create_result.canister_id,
                wasm_module: b"\0asm\x01\0\0\0".to_vec(),
                arg: Argument::default().serialize()?,
            };

            let args = Argument::from_candid((install_config,));

            wallet
                .call64::<(), _>(Principal::management_canister(), "install_code", args, 0)
                .call_and_wait()
                .await?;

            Ok(())
        },
    )
    .await
}

#[tokio::test]
async fn wallet_create_and_set_controller() {
    with_wallet_canister(None, async move |pic, agent, wallet_id| {
        eprintln!("Parent wallet canister id: {:?}", wallet_id.to_text());
        let wallet = WalletCanister::create(&agent, wallet_id).await?;
        // get the wallet wasm from the environment
        let wallet_wasm = get_wallet_wasm();
        // store the wasm into the wallet
        wallet
            .wallet_store_wallet_wasm(wallet_wasm.to_vec())
            .call_and_wait()
            .await?;

        // controller
        let other_agent_identity = create_basic_identity();
        let other_agent_principal = other_agent_identity.sender()?;
        let other_agent = create_agent(pic, other_agent_identity).await?;
        other_agent.fetch_root_key().await?;

        eprintln!("Agent id: {:?}", other_agent_principal.to_text());

        let create_result = wallet
            .wallet_create_wallet(
                1_000_000_000_000_u128,
                Some(vec![other_agent_principal]),
                None,
                None,
                None,
            )
            .await?;

        eprintln!(
            "Child wallet canister id: {:?}",
            create_result.canister_id.clone().to_text()
        );

        eprintln!("...build child_wallet");
        let child_wallet = WalletCanister::from_canister(
            Canister::builder()
                .with_agent(&other_agent)
                .with_canister_id(create_result.canister_id)
                .build()?,
        )
        .await?;

        eprintln!("...child_wallet.get_controllers");
        let (controller_list,) = child_wallet.get_controllers().call().await?;
        assert!(controller_list.len() == 1);
        assert_eq!(controller_list[0], other_agent_principal);

        eprintln!("...child_wallet.list_addresses");
        let (address_entries,): (Vec<ic_utils::interfaces::wallet::AddressEntry>,) =
            child_wallet.list_addresses().call().await?;
        for address in address_entries.iter() {
            eprintln!("id {:?} is a {:?}", address.id.to_text(), address.role);
        }

        Ok(())
    })
    .await
}

#[tokio::test]
async fn wallet_create_wallet() {
    with_wallet_canister(None, async move |_, agent, wallet_id| {
        eprintln!("Parent wallet canister id: {:?}", wallet_id.to_text());
        let wallet = WalletCanister::create(&agent, wallet_id).await?;
        let wallet_initial_balance = wallet.wallet_balance().await?;

        // get the wallet wasm from the environment
        let wallet_wasm = get_wallet_wasm();

        // store the wasm into the wallet
        wallet
            .wallet_store_wallet_wasm(wallet_wasm.to_vec())
            .call_and_wait()
            .await?;

        // create a child wallet
        let child_create_res = wallet
            .wallet_create_wallet(1_000_000_000_000_u128, None, None, None, None)
            .await?;

        eprintln!(
            "Created child wallet one.\nChild wallet one canister id: {:?}",
            child_create_res.canister_id.to_text()
        );

        let (child_wallet_balance,): (ic_utils::interfaces::wallet::BalanceResult<u64>,) = wallet
            .call64(
                child_create_res.canister_id,
                "wallet_balance",
                Argument::default(),
                0,
            )
            .call_and_wait()
            .await?;

        eprintln!(
            "Child wallet one cycle balance: {}",
            child_wallet_balance.amount
        );

        //
        // create a second child wallet
        //
        let child_two_create_res = wallet
            .wallet_create_wallet(2_100_000_000_000_u128, None, None, None, None)
            .await?;

        eprintln!(
            "Created child wallet two.\nChild wallet two canister id: {:?}",
            child_two_create_res.canister_id.to_text()
        );
        let (child_wallet_two_balance,): (ic_utils::interfaces::wallet::BalanceResult<u64>,) =
            wallet
                .call64(
                    child_two_create_res.canister_id,
                    "wallet_balance",
                    Argument::default(),
                    0,
                )
                .call_and_wait()
                .await?;
        eprintln!(
            "Child wallet two cycle balance: {}",
            child_wallet_two_balance.amount
        );

        //
        // Get wallet intermediate balance
        //
        let (wallet_intermediate_balance,) = wallet.wallet_balance64().call().await?;
        eprintln!(
            "Parent wallet initial balance: {}\n      intermediate balance:  {}",
            wallet_initial_balance.amount, wallet_intermediate_balance.amount
        );

        //
        // Create a grandchild wallet from second child wallet
        //
        #[derive(CandidType)]
        struct In {
            cycles: u64,
            settings: CanisterSettings,
        }
        let create_args = In {
            cycles: 1_000_000_000_000_u64,
            settings: CanisterSettings {
                controllers: None,
                compute_allocation: None,
                memory_allocation: None,
                freezing_threshold: None,
                reserved_cycles_limit: None,
                wasm_memory_limit: None,
                wasm_memory_threshold: None,
                log_visibility: None,
                log_memory_limit: None,
                environment_variables: None,
                snapshot_visibility: None,
            },
        };
        let args = Argument::from_candid((create_args,));

        let (grandchild_create_res,): (Result<ic_utils::interfaces::wallet::CreateResult, String>,) =
            wallet
                .call64(
                    child_two_create_res.canister_id,
                    "wallet_create_wallet",
                    args,
                    0,
                )
                .call_and_wait()
                .await?;
        let grandchild_create_res = grandchild_create_res?;

        eprintln!(
            "Created grandchild wallet from child wallet two.\nGrandchild wallet canister id: {:?}",
            grandchild_create_res.canister_id.to_text()
        );

        let (wallet_final_balance,) = wallet.wallet_balance64().call().await?;
        eprintln!(
            "Parent wallet initial balance: {}\n      final balance:  {}",
            wallet_initial_balance.amount, wallet_final_balance.amount
        );

        Ok(())
    }).await
}

#[tokio::test]
async fn wallet_canister_funds() {
    let provisional_amount = 1_000_000_000_000_000;
    with_wallet_canister(
        Some(provisional_amount),
        async move |pic, agent, wallet_id| {
            let alice = WalletCanister::create(&agent, wallet_id).await?;
            let bob = WalletCanister::create(
                &agent,
                create_wallet_canister(pic, &agent, Some(provisional_amount)).await?,
            )
            .await?;

            let alice_previous_balance = alice.wallet_balance().await?;
            let bob_previous_balance = bob.wallet_balance().await?;

            alice.wallet_send(*bob.canister_id(), 1_000_000).await?;

            let bob_balance = bob.wallet_balance().await?;

            let alice_balance = alice.wallet_balance().await?;
            eprintln!(
                "Alice previous: {}\n      current:  {}",
                alice_previous_balance.amount, alice_balance.amount
            );
            eprintln!(
                "Bob   previous: {}\n      current:  {}",
                bob_previous_balance.amount, bob_balance.amount
            );
            assert!(
                bob_balance.amount > bob_previous_balance.amount + 500_000,
                "Wrong: {} > {}",
                bob_balance.amount,
                bob_previous_balance.amount + 500_000
            );
            assert!(alice_balance.amount < alice_previous_balance.amount - 500_000);

            Ok(())
        },
    )
    .await
}

#[tokio::test]
async fn wallet_helper_functions() {
    with_wallet_canister(None, async move |pic, agent, wallet_id| {
        // name
        let wallet = WalletCanister::create(&agent, wallet_id).await?;
        let (name,) = wallet.name().call().await?;
        assert!(name.is_none(), "Name should be none.");

        let wallet_name = "Alice".to_string();

        wallet.set_name(wallet_name.clone()).call_and_wait().await?;
        let (name,) = wallet.name().call().await?;
        assert_eq!(name, Some(wallet_name));

        // controller
        let other_agent_identity = create_basic_identity();
        let other_agent_principal = other_agent_identity.sender()?;
        let other_agent = create_agent(pic, other_agent_identity).await?;
        other_agent.fetch_root_key().await?;

        let (controller_list,) = wallet.get_controllers().call().await?;
        assert_eq!(controller_list.len(), 1);
        assert_ne!(&controller_list[0], &other_agent_principal);

        wallet
            .add_controller(other_agent_principal)
            .call_and_wait()
            .await?;

        let (controller_list,) = wallet.get_controllers().call().await?;
        assert_eq!(controller_list.len(), 2);
        let added = if controller_list[0] == other_agent_principal {
            true
        } else {
            controller_list[1] == other_agent_principal
        };
        assert!(added);

        wallet
            .remove_controller(other_agent_principal)
            .call_and_wait()
            .await?;

        let (controller_list,) = wallet.get_controllers().call().await?;
        assert_eq!(controller_list.len(), 1);
        assert_ne!(&controller_list[0], &other_agent_principal);

        Ok(())
    })
    .await
}

mod sign_send {
    use ic_agent::{
        agent::{
            signed_query_inspect, signed_request_status_inspect, signed_update_inspect,
            ReplyResponse, RequestStatusResponse,
        },
        AgentError,
    };
    use ref_tests::{universal_canister::payload, with_universal_canister};
    use std::{thread, time};

    #[tokio::test]
    async fn query() {
        with_universal_canister(async move |_, agent, canister_id| {
            let arg = payload().reply_data(b"hello").build();
            let signed_query = agent.query(&canister_id, "query").with_arg(arg).sign()?;

            assert!(signed_query_inspect(
                signed_query.sender,
                signed_query.canister_id,
                &signed_query.method_name,
                &signed_query.arg,
                signed_query.ingress_expiry,
                signed_query.signed_query.clone()
            )
            .is_ok());

            let result = agent
                .query_signed(
                    signed_query.effective_canister_id,
                    signed_query.signed_query,
                )
                .await?;

            assert_eq!(result, b"hello");
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn update_then_request_status() {
        with_universal_canister(async move |_, agent, canister_id| {
            let arg = payload().reply_data(b"hello").build();
            let signed_update = agent.update(&canister_id, "update").with_arg(arg).sign()?;

            assert!(signed_update_inspect(
                signed_update.sender,
                signed_update.canister_id,
                &signed_update.method_name,
                &signed_update.arg,
                signed_update.ingress_expiry,
                signed_update.signed_update.clone()
            )
            .is_ok());

            let signed_request_status = agent.sign_request_status(
                signed_update.effective_canister_id,
                signed_update.request_id,
            )?;

            assert!(signed_request_status_inspect(
                signed_request_status.sender,
                &signed_request_status.request_id,
                signed_request_status.ingress_expiry,
                signed_request_status.signed_request_status.clone()
            )
            .is_ok());

            let _request_id = agent
                .update_signed(
                    signed_update.effective_canister_id,
                    signed_update.signed_update,
                )
                .await?;

            let ten_secs = time::Duration::from_secs(10);
            thread::sleep(ten_secs);

            let (response, _) = agent
                .request_status_signed(
                    &signed_request_status.request_id,
                    signed_request_status.effective_canister_id,
                    signed_request_status.signed_request_status.clone(),
                )
                .await?;

            assert!(
                matches!(response, RequestStatusResponse::Replied(ReplyResponse { arg: result, .. }) if result == b"hello")
            );
            Ok(())
        }).await
    }

    #[tokio::test]
    async fn forged_query() {
        with_universal_canister(async move |_, agent, canister_id| {
            let arg = payload().reply_data(b"hello").build();
            let mut signed_query = agent.query(&canister_id, "query").with_arg(arg).sign()?;

            signed_query.method_name = "non_query".to_string();

            let result = signed_query_inspect(
                signed_query.sender,
                signed_query.canister_id,
                &signed_query.method_name,
                &signed_query.arg,
                signed_query.ingress_expiry,
                signed_query.signed_query.clone(),
            );

            assert!(matches!(result,
                    Err(AgentError::CallDataMismatch{field, value_arg, value_cbor})
                    if field == *"method_name" && value_arg == *"non_query" && value_cbor == *"query"));

            Ok(())
        }).await
    }
}

mod identity {
    use candid::Principal;
    use ic_agent::{
        identity::{
            DelegatedIdentity, Delegation, Prime256v1Identity, Secp256k1Identity, SignedDelegation,
        },
        Identity,
    };
    use rand::RngExt;
    use ref_tests::utils::{create_agent, create_basic_identity};
    use ref_tests::{
        universal_canister::payload, with_universal_canister, with_universal_canister_as,
    };

    /// Build a DER-encoded SubjectPublicKeyInfo for a canister signature key.
    ///
    /// OID 1.3.6.1.4.1.56387.1.2; BIT STRING payload: `| len(canister_id) | canister_id | seed |`.
    fn canister_sig_pubkey_der(canister_id: Principal, seed: &[u8]) -> Vec<u8> {
        fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = value.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len < 0x100 {
                out.extend_from_slice(&[0x81, len as u8]);
            } else {
                out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
            }
            out.extend_from_slice(value);
            out
        }
        let id_bytes = canister_id.as_slice();
        let mut raw_key = Vec::with_capacity(1 + id_bytes.len() + seed.len());
        raw_key.push(id_bytes.len() as u8);
        raw_key.extend_from_slice(id_bytes);
        raw_key.extend_from_slice(seed);
        // OID 1.3.6.1.4.1.56387.1.2
        let oid_tlv = der_tlv(
            0x06,
            &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xb8, 0x43, 0x01, 0x02],
        );
        let alg_id = der_tlv(0x30, &oid_tlv);
        let mut bit_string_content = vec![0x00u8]; // 0 unused bits
        bit_string_content.extend_from_slice(&raw_key);
        let bit_string = der_tlv(0x03, &bit_string_content);
        let mut spki_content = alg_id;
        spki_content.extend_from_slice(&bit_string);
        der_tlv(0x30, &spki_content)
    }

    #[derive(serde::Serialize)]
    struct CanisterSigEnvelope<'a> {
        #[serde(with = "serde_bytes")]
        certificate: &'a [u8],
        tree: &'a ic_certification::HashTree,
    }

    #[tokio::test]
    async fn delegated_eddsa_identity() {
        let sending_identity = create_basic_identity();
        let signing_identity = create_basic_identity();
        let delegation = Delegation {
            expiration: i64::MAX as u64,
            pubkey: signing_identity.public_key().unwrap(),
            targets: None,
            permissions: None,
        };
        let signature = sending_identity.sign_delegation(&delegation).unwrap();
        let delegated_identity = DelegatedIdentity::new(
            signature.public_key.unwrap(),
            Box::new(signing_identity),
            vec![SignedDelegation {
                delegation,
                signature: signature.signature.unwrap(),
            }],
        )
        .unwrap();
        with_universal_canister_as(delegated_identity, async move |_, agent, canister| {
            let payload = payload().caller().append_and_reply().build();
            let caller_resp = agent
                .query(&canister, "query")
                .with_arg(payload)
                .call()
                .await
                .unwrap();
            let caller = Principal::from_slice(&caller_resp);
            assert_eq!(caller, sending_identity.sender().unwrap());
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn delegated_ecdsa_identity() {
        let sending_identity = Secp256k1Identity::from_private_key(
            k256::SecretKey::from_slice(&rand::rng().random::<[u8; 32]>()).unwrap(),
        );
        let signing_identity = Prime256v1Identity::from_private_key(
            p256::SecretKey::from_slice(&rand::rng().random::<[u8; 32]>()).unwrap(),
        );
        let delegation = Delegation {
            expiration: i64::MAX as u64,
            pubkey: signing_identity.public_key().unwrap(),
            targets: None,
            permissions: None,
        };
        let signature = sending_identity.sign_delegation(&delegation).unwrap();
        let delegated_identity = DelegatedIdentity::new(
            signature.public_key.unwrap(),
            Box::new(signing_identity),
            vec![SignedDelegation {
                delegation,
                signature: signature.signature.unwrap(),
            }],
        )
        .unwrap();
        with_universal_canister_as(delegated_identity, async |_, agent, canister| {
            let payload = payload().caller().append_and_reply().build();
            let caller_resp = agent
                .query(&canister, "query")
                .with_arg(payload)
                .call()
                .await
                .unwrap();
            let caller = Principal::from_slice(&caller_resp);
            assert_eq!(caller, sending_identity.sender().unwrap());
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn delegated_canister_sig_identity() {
        use ic_certification::{labeled, leaf};
        use sha2::{Digest, Sha256};

        with_universal_canister(async |pic, agent, canister_id| {
            // Fetch the local network's root key (needed to verify the canister signature).
            let root_key = agent
                .status()
                .await?
                .root_key
                .expect("root_key should be present in status");

            // Empty seed: identifies this particular "key slot" within the canister.
            let seed: &[u8] = b"";

            // The canister signature public key encodes (canister_id, seed) in DER.
            let from_key = canister_sig_pubkey_der(canister_id, seed);

            // The identity that will actually sign envelopes once the delegation is in place.
            let signing_identity = create_basic_identity();

            // Build the delegation: canister_sig_key → signing_identity.
            let delegation = Delegation {
                pubkey: signing_identity.public_key().unwrap(),
                expiration: i64::MAX as u64,
                targets: None,
                permissions: None,
            };

            // Build the signature tree:
            //   ["sig", sha256(seed), sha256(delegation.signable())] = ""
            let msg = delegation.signable();
            let seed_hash: [u8; 32] = Sha256::digest(seed).into();
            let msg_hash: [u8; 32] = Sha256::digest(&msg).into();
            let sig_tree = labeled(
                "sig",
                labeled(seed_hash.as_ref(), labeled(msg_hash.as_ref(), leaf(vec![]))),
            );

            // Set certified_data = reconstruct(sig_tree) in an update call.
            agent
                .update(&canister_id, "update")
                .with_arg(
                    payload()
                        .push_bytes(&sig_tree.digest())
                        .certified_data_set()
                        .reply()
                        .build(),
                )
                .call_and_wait()
                .await?;

            // Retrieve the data certificate in a query call.
            // The certificate contains the IC's certification of certified_data.
            let data_cert_bytes = agent
                .query(&canister_id, "query")
                .with_arg(payload().data_certificate().append_and_reply().build())
                .call()
                .await?;

            // Assemble the canister signature: tag(55799, { certificate, tree }).
            // The replica requires the CBOR self-describing tag 0xd9d9f7.
            let mut canister_sig = vec![0xd9u8, 0xd9, 0xf7];
            serde_cbor_2::to_writer(
                &mut canister_sig,
                &CanisterSigEnvelope {
                    certificate: &data_cert_bytes,
                    tree: &sig_tree,
                },
            )?;

            // Construct the delegated identity and verify the chain.
            let delegated_identity = DelegatedIdentity::new_with_root_key(
                from_key,
                Box::new(signing_identity),
                vec![SignedDelegation {
                    delegation,
                    signature: canister_sig,
                }],
                &root_key,
            )
            .expect("canister signature delegation chain should be valid");
            let expected_principal = delegated_identity.sender().unwrap();

            // Confirm the replica reports the correct caller for the delegated identity.
            let delegated_agent = create_agent(pic, delegated_identity).await?;
            let caller_resp = delegated_agent
                .query(&canister_id, "query")
                .with_arg(payload().caller().append_and_reply().build())
                .call()
                .await?;
            assert_eq!(Principal::from_slice(&caller_resp), expected_principal);

            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn sender_info_via_canister_sig() {
        use ic_agent::identity::InfoAwareIdentity;
        use ic_certification::{fork, labeled, leaf};
        use sha2::{Digest, Sha256};

        with_universal_canister(async |pic, agent, canister_id| {
            let root_key = agent
                .status()
                .await?
                .root_key
                .expect("root_key should be present in status");

            // The seed identifies this key slot within the canister. A single seed is reused for
            // both the delegation signature and the sender info signature — the combined tree
            // covers both message hashes under the same seed hash.
            let seed: &[u8] = b"sender-info-test";
            let from_key = canister_sig_pubkey_der(canister_id, seed);

            let signing_identity = create_basic_identity();

            let delegation = Delegation {
                pubkey: signing_identity.public_key().unwrap(),
                expiration: i64::MAX as u64,
                targets: None,
                permissions: None,
            };

            // Compute hash of the delegation message.
            let deleg_msg = delegation.signable();
            let seed_hash: [u8; 32] = Sha256::digest(seed).into();
            let deleg_hash: [u8; 32] = Sha256::digest(&deleg_msg).into();

            // Compute hash of the sender info payload: domain_sep || b"test".
            let sender_info_data: &[u8] = b"test";
            let mut sender_info_payload =
                Vec::with_capacity(b"\x0Eic-sender-info".len() + sender_info_data.len());
            sender_info_payload.extend_from_slice(b"\x0Eic-sender-info");
            sender_info_payload.extend_from_slice(sender_info_data);
            let sender_info_hash: [u8; 32] = Sha256::digest(&sender_info_payload).into();

            // Build a combined signature tree covering both messages under the same seed.
            // The certified_data is the digest of this tree; the same CBOR envelope is valid
            // for both the delegation lookup and the sender info lookup.
            //
            // Hash tree lookup assumes sorted label order within a fork, so put the
            // lexicographically smaller hash on the left.
            let (left_hash, right_hash): (&[u8], &[u8]) = if deleg_hash <= sender_info_hash {
                (&deleg_hash, &sender_info_hash)
            } else {
                (&sender_info_hash, &deleg_hash)
            };
            let sig_tree = labeled(
                "sig",
                labeled(
                    seed_hash.as_ref(),
                    fork(
                        labeled(left_hash, leaf(vec![])),
                        labeled(right_hash, leaf(vec![])),
                    ),
                ),
            );

            agent
                .update(&canister_id, "update")
                .with_arg(
                    payload()
                        .push_bytes(&sig_tree.digest())
                        .certified_data_set()
                        .reply()
                        .build(),
                )
                .call_and_wait()
                .await?;

            let data_cert_bytes = agent
                .query(&canister_id, "query")
                .with_arg(payload().data_certificate().append_and_reply().build())
                .call()
                .await?;

            let mut canister_sig = vec![0xd9u8, 0xd9, 0xf7];
            serde_cbor_2::to_writer(
                &mut canister_sig,
                &CanisterSigEnvelope {
                    certificate: &data_cert_bytes,
                    tree: &sig_tree,
                },
            )?;

            // The delegated identity presents the canister sig key as its public key; the inner
            // signing_identity actually signs envelopes via the delegation chain.
            let delegated_identity = DelegatedIdentity::new_with_root_key(
                from_key,
                Box::new(signing_identity),
                vec![SignedDelegation {
                    delegation,
                    signature: canister_sig.clone(),
                }],
                &root_key,
            )
            .expect("canister signature delegation chain should be valid");

            // Wrap the delegated identity so every request carries certified sender info.
            // The same canister_sig is valid for the sender info lookup in the combined tree.
            let info_identity = InfoAwareIdentity::new_with_root_key(
                delegated_identity,
                sender_info_data.to_vec(),
                canister_sig,
                &root_key,
            )
            .expect("sender info canister signature should be valid");

            let info_agent = create_agent(pic, info_identity).await?;

            // The UC reads the caller's sender info data blob and returns it in the reply.
            let resp = info_agent
                .query(&canister_id, "query")
                .with_arg(payload().msg_caller_info_data().append_and_reply().build())
                .call()
                .await?;

            assert_eq!(resp, sender_info_data);

            Ok(())
        })
        .await
    }
}
