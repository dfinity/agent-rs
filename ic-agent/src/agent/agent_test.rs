use self::mock::{
    assert_mock, assert_single_mock, assert_single_mock_count, mock, mock_additional,
};
use crate::{
    agent::{
        signed_query_inspect, signed_request_status_inspect, signed_update_inspect, status::Value,
        EnvelopeContent, NonceFactory, Status,
    },
    export::Principal,
    identity::{AnonymousIdentity, BasicIdentity, DelegatedIdentity, SignedDelegation},
    Agent, AgentError, Certificate, Identity,
};
use candid::{Encode, Nat};
use futures_util::FutureExt;
use ic_certification::{Delegation, Label};
use ic_transport_types::{
    NodeSignature, QueryResponse, ReadStateResponse, RejectCode, RejectResponse, ReplyResponse,
    TransportCallResponse,
};
use std::{collections::BTreeMap, str::FromStr, sync::Arc, time::Duration};
#[cfg(all(target_family = "wasm", feature = "wasm-bindgen"))]
use wasm_bindgen_test::wasm_bindgen_test;

use crate::agent::route_provider::{RoundRobinRouteProvider, RouteProvider};
#[cfg(all(target_family = "wasm", feature = "wasm-bindgen"))]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

fn make_agent(url: &str) -> Agent {
    let builder = Agent::builder().with_url(url);
    builder.with_verify_query_signatures(false).build().unwrap()
}

fn make_agent_with_route_provider(
    route_provider: Arc<dyn RouteProvider>,
    tcp_retries: usize,
) -> Agent {
    Agent::builder()
        .with_arc_route_provider(route_provider)
        .with_max_tcp_error_retries(tcp_retries)
        .with_verify_query_signatures(false)
        .build()
        .unwrap()
}

fn make_untimed_agent(url: &str) -> Agent {
    Agent::builder()
        .with_url(url)
        .with_verify_query_signatures(false)
        .with_ingress_expiry(Duration::from_secs(u32::MAX.into()))
        .with_max_certificate_delegation_age(Duration::from_secs(u32::MAX.into()))
        .build()
        .unwrap()
}

fn make_certifying_agent(url: &str) -> Agent {
    Agent::builder()
        .with_url(url)
        .with_ingress_expiry(Duration::from_secs(u32::MAX.into()))
        .with_max_certificate_delegation_age(Duration::from_secs(u32::MAX.into()))
        .build()
        .unwrap()
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn query() -> Result<(), AgentError> {
    let blob = Vec::from("Hello World");
    let response = QueryResponse::Replied {
        reply: ReplyResponse { arg: blob.clone() },
        signatures: vec![],
    };

    let (query_mock, url) = mock(
        "POST",
        "/api/v3/canister/aaaaa-aa/query",
        200,
        serde_cbor_2::to_vec(&response)?,
        Some("application/cbor"),
    )
    .await;

    let agent = make_agent(&url);
    let result = agent
        .query_raw(
            Principal::management_canister(),
            Principal::management_canister(),
            "main".to_string(),
            vec![],
            None,
            false,
            None,
        )
        .await;

    assert_mock(query_mock).await;

    assert_eq!(result?, blob);

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn query_error() -> Result<(), AgentError> {
    let (query_mock, url) =
        mock("POST", "/api/v3/canister/aaaaa-aa/query", 500, vec![], None).await;
    let agent = make_agent(&url);

    let result = agent
        .query_raw(
            Principal::management_canister(),
            Principal::management_canister(),
            "greet".to_string(),
            vec![],
            None,
            false,
            None,
        )
        .await;

    assert_mock(query_mock).await;

    assert!(result.is_err());

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn query_rejected() -> Result<(), AgentError> {
    let response: QueryResponse = QueryResponse::Rejected {
        reject: RejectResponse {
            reject_code: RejectCode::DestinationInvalid,
            reject_message: "Rejected Message".to_string(),
            error_code: Some("Error code".to_string()),
        },
        signatures: vec![],
    };

    let (query_mock, url) = mock(
        "POST",
        "/api/v3/canister/aaaaa-aa/query",
        200,
        serde_cbor_2::to_vec(&response)?,
        Some("application/cbor"),
    )
    .await;

    let agent = make_agent(&url);

    let result = agent
        .query_raw(
            Principal::management_canister(),
            Principal::management_canister(),
            "greet".to_string(),
            vec![],
            None,
            false,
            None,
        )
        .await;

    assert_mock(query_mock).await;

    match result {
        Err(AgentError::UncertifiedReject {
            reject: replica_error,
            ..
        }) => {
            assert_eq!(replica_error.reject_code, RejectCode::DestinationInvalid);
            assert_eq!(replica_error.reject_message, "Rejected Message");
            assert_eq!(replica_error.error_code, Some("Error code".to_string()));
        }
        result => unreachable!("{:?}", result),
    }

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn call_error() -> Result<(), AgentError> {
    let (call_mock, url) = mock("POST", "/api/v4/canister/aaaaa-aa/call", 500, vec![], None).await;

    let agent = make_agent(&url);

    let result = agent
        .update(&Principal::management_canister(), "greet")
        .with_arg([])
        .call()
        .await;

    assert_mock(call_mock).await;

    assert!(result.is_err());

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn call_rejected() -> Result<(), AgentError> {
    let reject_response = RejectResponse {
        reject_code: RejectCode::SysTransient,
        reject_message: "Test reject message".to_string(),
        error_code: Some("Test error code".to_string()),
    };

    let reject_body = TransportCallResponse::NonReplicatedRejection(reject_response.clone());

    let body = serde_cbor_2::to_vec(&reject_body).unwrap();

    let (call_mock, url) = mock(
        "POST",
        "/api/v4/canister/aaaaa-aa/call",
        200,
        body,
        Some("application/cbor"),
    )
    .await;

    let agent = make_agent(&url);

    let result = agent
        .update(&Principal::management_canister(), "greet")
        .with_arg([])
        .call()
        .await;

    assert_mock(call_mock).await;

    assert!(
        matches!(result, Err(AgentError::UncertifiedReject { reject, .. }) if reject == reject_response)
    );

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn call_rejected_without_error_code() -> Result<(), AgentError> {
    let non_replicated_reject = RejectResponse {
        reject_code: RejectCode::SysTransient,
        reject_message: "Test reject message".to_string(),
        error_code: None,
    };

    let reject_body = TransportCallResponse::NonReplicatedRejection(non_replicated_reject.clone());

    let canister_id_str = "aaaaa-aa";

    let body = serde_cbor_2::to_vec(&reject_body).unwrap();

    let (call_mock, url) = mock(
        "POST",
        format!("/api/v4/canister/{canister_id_str}/call").as_str(),
        200,
        body,
        Some("application/cbor"),
    )
    .await;

    let agent = make_agent(&url);

    let result = agent
        .update(&Principal::from_str(canister_id_str).unwrap(), "greet")
        .with_arg([])
        .call()
        .await;

    assert_mock(call_mock).await;

    assert!(
        matches!(result, Err(AgentError::UncertifiedReject { reject, .. }) if reject == non_replicated_reject)
    );

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn status() -> Result<(), AgentError> {
    let map = BTreeMap::new();
    let response = serde_cbor_2::Value::Map(map);
    let (read_mock, url) = mock(
        "GET",
        "/api/v2/status",
        200,
        serde_cbor_2::to_vec(&response)?,
        Some("application/cbor"),
    )
    .await;

    let agent = make_agent(&url);
    let result = agent.status().await;

    assert_mock(read_mock).await;
    assert!(matches!(result, Ok(Status { .. })));

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn status_okay() -> Result<(), AgentError> {
    let map = BTreeMap::new();
    let response = serde_cbor_2::Value::Map(map);
    let (read_mock, url) = mock(
        "GET",
        "/api/v2/status",
        200,
        serde_cbor_2::to_vec(&response)?,
        Some("application/cbor"),
    )
    .await;

    let agent = make_agent(&url);
    let result = agent.status().await;

    assert_mock(read_mock).await;

    assert!(result.is_ok());

    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
async fn reqwest_client_status_okay_when_request_retried() -> Result<(), AgentError> {
    let map = BTreeMap::new();
    let response = serde_cbor_2::Value::Map(map);
    let (read_mock, url) = mock(
        "GET",
        "/api/v2/status",
        200,
        serde_cbor_2::to_vec(&response)?,
        Some("application/cbor"),
    )
    .await;
    // Without retry request should fail.
    let non_working_url = "http://127.0.0.1:4444";
    let tcp_retries = 0;
    let route_provider = RoundRobinRouteProvider::new(vec![non_working_url, &url]).unwrap();
    let agent = make_agent_with_route_provider(Arc::new(route_provider), tcp_retries);
    let result = agent.status().await;
    assert!(result.is_err());

    // With retry request should succeed.
    let tcp_retries = 1;
    let route_provider = RoundRobinRouteProvider::new(vec![non_working_url, &url]).unwrap();
    let agent = make_agent_with_route_provider(Arc::new(route_provider), tcp_retries);
    let result = agent.status().await;

    assert_mock(read_mock).await;

    assert!(result.is_ok());
    Ok(())
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// test that the agent (re)tries to reach the server.
// We spawn an agent that waits 400ms between requests, and times out after 600ms. The agent is
// expected to hit the server at ~ 0ms and ~ 400 ms, and then shut down at 600ms, so we check that
// the server got two requests.
async fn status_error() -> Result<(), AgentError> {
    // This mock is never asserted as we don't know (nor do we need to know) how many times
    // it is called.
    let (_read_mock, url) = mock("GET", "/api/v2/status", 500, vec![], None).await;

    let agent = make_agent(&url);
    let result = agent.status().await;

    assert!(result.is_err());

    Ok(())
}

const REQ_WITH_DELEGATED_CERT_PATH: [&str; 1] = ["time"];
const REQ_WITH_DELEGATED_CERT_CANISTER: &str = "ivg37-qiaaa-aaaab-aaaga-cai";
// This file is a mainnet POST response body to /api/v3/canister/ivg37-.../read_state with path /time
const REQ_WITH_DELEGATED_CERT_RESPONSE: &[u8] = include_bytes!("agent_test/ivg37_time.bin");

// this is the same response as REQ_WITH_DELEGATED_CERT_RESPONSE, but with a manually pruned /canister_ranges.
// Run the ref-tests bin prune-ranges to generate it.
const PRUNED_RANGES: &[u8] = include_bytes!("agent_test/ivg37_time_pruned_ranges.bin");

// This file is a mainnet POST response body to /api/v2/canister/ivg37-.../read_state (old format).
// The delegation cert uses /subnet/<subnet_id>/canister_ranges instead of /canister_ranges/<subnet_id>/<shard>.
const DELEGATED_CERT_SUBNET_RANGES: &[u8] = include_bytes!("agent_test/ivg37_delegated_v2.bin");
// Same as above, but with /subnet/<subnet_id>/canister_ranges manually pruned.
const DELEGATED_CERT_SUBNET_RANGES_PRUNED: &[u8] =
    include_bytes!("agent_test/ivg37_delegated_v2_pruned_subnet.bin");

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// asserts that a delegated certificate with correct /subnet/<subnetid>/canister_ranges
// passes the certificate verification
async fn check_subnet_range_with_valid_range() {
    let (_read_mock, url) = mock(
        "POST",
        "/api/v3/canister/ivg37-qiaaa-aaaab-aaaga-cai/read_state",
        200,
        REQ_WITH_DELEGATED_CERT_RESPONSE.into(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_untimed_agent(&url);
    let _result = agent
        .read_state_raw(
            vec![REQ_WITH_DELEGATED_CERT_PATH
                .into_iter()
                .map(Label::from)
                .collect()],
            Principal::from_text(REQ_WITH_DELEGATED_CERT_CANISTER).unwrap(),
        )
        .await
        .expect("read state failed");
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// asserts that a delegated certificate with /subnet/<subnetid>/canister_ranges that don't include
// the canister gets rejected by the cert verification because the subnet is not authorized to
// respond to requests for this canister. We do this by using a correct response but serving it
// for the wrong canister, which a malicious node might do.
async fn check_subnet_range_with_unauthorized_range() {
    let wrong_canister = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
    let (_read_mock, url) = mock(
        "POST",
        "/api/v3/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/read_state",
        200,
        REQ_WITH_DELEGATED_CERT_RESPONSE.into(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_untimed_agent(&url);
    let result = agent
        .read_state_raw(
            vec![REQ_WITH_DELEGATED_CERT_PATH
                .into_iter()
                .map(Label::from)
                .collect()],
            wrong_canister,
        )
        .await;
    assert_eq!(result, Err(AgentError::CertificateNotAuthorized()));
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// asserts that a delegated certificate with pruned/removed /subnet/<subnetid>/canister_ranges
// gets rejected by the cert verification. We do this by using a correct response that has
// the leaf manually pruned
async fn check_subnet_range_with_pruned_range() {
    let canister = Principal::from_text("ivg37-qiaaa-aaaab-aaaga-cai").unwrap();
    let (_read_mock, url) = mock(
        "POST",
        "/api/v3/canister/ivg37-qiaaa-aaaab-aaaga-cai/read_state",
        200,
        PRUNED_RANGES.into(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_untimed_agent(&url);
    let result = agent
        .read_state_raw(
            vec![REQ_WITH_DELEGATED_CERT_PATH
                .into_iter()
                .map(Label::from)
                .collect()],
            canister,
        )
        .await;
    assert!(result.is_err());
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// asserts that a delegated certificate using the older /subnet/<subnetid>/canister_ranges path
// passes certificate verification via the fallback path in check_delegation
async fn check_subnet_range_fallback_valid_range() {
    let (_read_mock, url) = mock(
        "POST",
        "/api/v3/canister/ivg37-qiaaa-aaaab-aaaga-cai/read_state",
        200,
        DELEGATED_CERT_SUBNET_RANGES.into(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_untimed_agent(&url);
    let _result = agent
        .read_state_raw(
            vec![REQ_WITH_DELEGATED_CERT_PATH
                .into_iter()
                .map(Label::from)
                .collect()],
            Principal::from_text(REQ_WITH_DELEGATED_CERT_CANISTER).unwrap(),
        )
        .await
        .expect("read state failed");
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// asserts that a delegated certificate using /subnet/<subnetid>/canister_ranges that doesn't
// include the canister gets rejected via the fallback path
async fn check_subnet_range_fallback_unauthorized_range() {
    let wrong_canister = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
    let (_read_mock, url) = mock(
        "POST",
        "/api/v3/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/read_state",
        200,
        DELEGATED_CERT_SUBNET_RANGES.into(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_untimed_agent(&url);
    let result = agent
        .read_state_raw(
            vec![REQ_WITH_DELEGATED_CERT_PATH
                .into_iter()
                .map(Label::from)
                .collect()],
            wrong_canister,
        )
        .await;
    assert_eq!(result, Err(AgentError::CertificateNotAuthorized()));
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// asserts that a delegated certificate with both canister range paths absent or pruned
// fails cert verification (exercises the fallback returning an error)
async fn check_subnet_range_fallback_pruned_range() {
    let canister = Principal::from_text("ivg37-qiaaa-aaaab-aaaga-cai").unwrap();
    let (_read_mock, url) = mock(
        "POST",
        "/api/v3/canister/ivg37-qiaaa-aaaab-aaaga-cai/read_state",
        200,
        DELEGATED_CERT_SUBNET_RANGES_PRUNED.into(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_untimed_agent(&url);
    let result = agent
        .read_state_raw(
            vec![REQ_WITH_DELEGATED_CERT_PATH
                .into_iter()
                .map(Label::from)
                .collect()],
            canister,
        )
        .await;
    assert!(result.is_err());
}

/// Returns how long ago the NNS delegation in a recorded `read_state` response body was issued.
fn recorded_delegation_age(read_state_response: &[u8]) -> Duration {
    let response: ic_transport_types::ReadStateResponse =
        serde_cbor_2::from_slice(read_state_response).unwrap();
    let cert: Certificate = serde_cbor_2::from_slice(&response.certificate).unwrap();
    let delegation_cert: Certificate =
        serde_cbor_2::from_slice(&cert.delegation.unwrap().certificate).unwrap();
    let issued = crate::agent::response_authentication::lookup_time(&delegation_cert).unwrap();
    // `SystemTime::now` panics on wasm32-unknown-unknown; `OffsetDateTime::now_utc` uses the
    // browser clock there, as the verifier does.
    let age = time::OffsetDateTime::now_utc()
        - time::OffsetDateTime::from_unix_timestamp_nanos(issued.into()).unwrap();
    age.try_into().unwrap()
}

/// An agent that accepts certificates of any age, but delegations only up to `max_delegation_age`.
fn make_delegation_age_bounded_agent(url: &str, max_delegation_age: Duration) -> Agent {
    Agent::builder()
        .with_url(url)
        .with_verify_query_signatures(false)
        .with_ingress_expiry(Duration::from_secs(u32::MAX.into()))
        .with_max_certificate_delegation_age(max_delegation_age)
        .build()
        .unwrap()
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// A delegation older than `max_certificate_delegation_age` must be rejected for canister-scoped
// certificates even when the certificate carrying it is acceptable. Otherwise a delegation recorded
// while a canister was on subnet A would keep A authoritative for it after the canister migrated
// to subnet B.
async fn canister_cert_with_stale_delegation_is_rejected() {
    let canister = Principal::from_text(REQ_WITH_DELEGATED_CERT_CANISTER).unwrap();
    let age = recorded_delegation_age(REQ_WITH_DELEGATED_CERT_RESPONSE);
    let margin = Duration::from_secs(60 * 60);
    let (_read_mock, url) = mock(
        "POST",
        "/api/v3/canister/ivg37-qiaaa-aaaab-aaaga-cai/read_state",
        200,
        REQ_WITH_DELEGATED_CERT_RESPONSE.into(),
        Some("application/cbor"),
    )
    .await;
    let read = |agent: Agent| async move {
        agent
            .read_state_raw(
                vec![REQ_WITH_DELEGATED_CERT_PATH
                    .into_iter()
                    .map(Label::from)
                    .collect()],
                canister,
            )
            .await
    };

    let too_strict = age - margin;
    assert_eq!(
        read(make_delegation_age_bounded_agent(&url, too_strict))
            .await
            .unwrap_err(),
        AgentError::CertificateOutdated(too_strict)
    );
    // The same response passes once the bound admits the delegation, so the rejection above is
    // due to the delegation's age and nothing else.
    read(make_delegation_age_bounded_agent(&url, age + margin))
        .await
        .expect("delegation within the bound must be accepted");
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
// Same as above, for subnet-scoped certificates, whose delegation is checked by
// `check_delegation_for_subnet`.
async fn subnet_cert_with_stale_delegation_is_rejected() {
    let subnet_id =
        Principal::from_text("uzr34-akd3s-xrdag-3ql62-ocgoh-ld2ao-tamcv-54e7j-krwgb-2gm4z-oqe")
            .unwrap();
    let age = recorded_delegation_age(NODE_KEYS_UZR34);
    let margin = Duration::from_secs(60 * 60);
    let (_read_mock, url) = mock(
        "POST",
        &format!("/api/v3/subnet/{subnet_id}/read_state"),
        200,
        NODE_KEYS_UZR34.into(),
        Some("application/cbor"),
    )
    .await;
    let read = |agent: Agent| async move {
        agent
            .read_subnet_state_raw(vec![vec![Label::from_bytes(b"subnet")]], subnet_id)
            .await
    };

    let too_strict = age - margin;
    assert_eq!(
        read(make_delegation_age_bounded_agent(&url, too_strict))
            .await
            .unwrap_err(),
        AgentError::CertificateOutdated(too_strict)
    );
    read(make_delegation_age_bounded_agent(&url, age + margin))
        .await
        .expect("delegation within the bound must be accepted");
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn wrong_subnet_query_certificate() {
    // these responses are for canister 224od-giaaa-aaaao-ae5vq-cai
    let wrong_canister = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
    let (mut read_mock, url) = mock(
        "POST",
        &format!("/api/v3/canister/{wrong_canister}/read_state"),
        200,
        SUBNET_224OD.into(),
        Some("application/cbor"),
    )
    .await;
    let blob = Encode!(&Nat::from(12u8)).unwrap();
    let response = QueryResponse::Replied {
        reply: ReplyResponse { arg: blob.clone() },
        signatures: vec![NodeSignature {
            timestamp: 1_697_831_349_698_624_964,
            signature: hex::decode("4bb6ba316623395d56d8e2834ece39d2c81d47e76a9fd122e1457963be6a83a5589e2c98c7b4d8b3c6c7b11c74b8ce9dcb345b5d1bd91706a643f33c7b509b0b").unwrap(),
            identity: "oo4np-rrvnz-5vram-kglex-enhkp-uew6q-vdf6z-whj4x-v44jd-tebaw-nqe".parse().unwrap()
        }],
    };
    mock_additional(
        &mut read_mock,
        "POST",
        &format!("/api/v3/canister/{wrong_canister}/query"),
        200,
        serde_cbor_2::to_vec(&response).unwrap(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_certifying_agent(&url);
    let result = agent.query(&wrong_canister, "getVersion").call().await;
    assert!(matches!(
        dbg!(result.unwrap_err()),
        AgentError::CertificateNotAuthorized()
    ));
    assert_single_mock(
        "POST",
        &format!("/api/v3/canister/{wrong_canister}/read_state"),
        &read_mock,
    )
    .await;
}

// This file is a mainnet POST response body to /api/v3/canister/224od-.../read_state with path /subnet
const SUBNET_224OD: &[u8] = include_bytes!("agent_test/224od_subnet.bin");

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn no_cert() {
    let canister = Principal::from_text("224od-giaaa-aaaao-ae5vq-cai").unwrap();
    let (mut read_mock, url) = mock(
        "POST",
        "/api/v3/canister/224od-giaaa-aaaao-ae5vq-cai/read_state",
        200,
        SUBNET_224OD.into(),
        Some("application/cbor"),
    )
    .await;
    let blob = Encode!(&Nat::from(12u8)).unwrap();
    let response = QueryResponse::Replied {
        reply: ReplyResponse { arg: blob.clone() },
        signatures: vec![],
    };
    mock_additional(
        &mut read_mock,
        "POST",
        "/api/v3/canister/224od-giaaa-aaaao-ae5vq-cai/query",
        200,
        serde_cbor_2::to_vec(&response).unwrap(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_certifying_agent(&url);
    let result = agent.query(&canister, "getVersion").call().await;
    assert!(matches!(result.unwrap_err(), AgentError::MissingSignature));
    assert_mock(read_mock).await;
}

// A node of the subnet that SUBNET_224OD certifies.
const NODE_224OD: &str = "5jbfj-wygyf-jzcjw-s6ali-nlazr-nbejd-sfw6h-v44fg-hh34c-khde2-lqe";

// Queries 224od-giaaa-aaaao-ae5vq-cai and gets a reply that NODE_224OD signed with `signature`.
async fn query_with_node_signature(signature: Vec<u8>) -> AgentError {
    let canister = Principal::from_text("224od-giaaa-aaaao-ae5vq-cai").unwrap();
    let (mut read_mock, url) = mock(
        "POST",
        "/api/v3/canister/224od-giaaa-aaaao-ae5vq-cai/read_state",
        200,
        SUBNET_224OD.into(),
        Some("application/cbor"),
    )
    .await;
    let response = QueryResponse::Replied {
        reply: ReplyResponse {
            arg: Encode!(&Nat::from(12u8)).unwrap(),
        },
        signatures: vec![NodeSignature {
            timestamp: 0,
            signature,
            identity: Principal::from_text(NODE_224OD).unwrap(),
        }],
    };
    mock_additional(
        &mut read_mock,
        "POST",
        "/api/v3/canister/224od-giaaa-aaaao-ae5vq-cai/query",
        200,
        serde_cbor_2::to_vec(&response).unwrap(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_certifying_agent(&url);
    let result = agent.query(&canister, "getVersion").call().await;
    assert_mock(read_mock).await;
    result.unwrap_err()
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn wrong_node_signature() {
    // The signature of TEST 1 of RFC 8032, which is well-formed, but by another key of another
    // message.
    let rfc8032_signature = hex::decode("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").unwrap();
    // A signature whose R has y = 2, which is not the y-coordinate of a point on the curve.
    let mut r_not_on_curve = vec![0; 64];
    r_not_on_curve[0] = 2;
    for signature in [rfc8032_signature, r_not_on_curve] {
        assert!(matches!(
            query_with_node_signature(signature).await,
            AgentError::QuerySignatureVerificationFailed
        ));
    }
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn node_signature_of_wrong_length() {
    for length in [63, 65] {
        assert!(matches!(
            query_with_node_signature(vec![0; length]).await,
            AgentError::MalformedSignature
        ));
    }
}

// This file is a mainnet POST response body to /api/v3/subnet/uzr34-.../read_state with paths /canister_ranges/hex(uzr34-...) and /subnet/hex(uzr34-...)
const NODE_KEYS_UZR34: &[u8] = include_bytes!("agent_test/uzr34_node_keys.bin");

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn too_many_delegations() {
    // Use the certificate as its own delegation, and repeat the process the specified number of times
    fn self_delegate_cert(subnet_id: &[u8], cert: &Certificate, depth: u32) -> Certificate {
        let mut current = cert.clone();
        for _ in 0..depth {
            current = Certificate {
                tree: current.tree.clone(),
                signature: current.signature.clone(),
                delegation: Some(Delegation {
                    subnet_id: subnet_id.to_vec(),
                    certificate: serde_cbor_2::to_vec(&current).unwrap(),
                }),
            }
        }
        current
    }

    let subnet_id =
        Principal::from_text("uzr34-akd3s-xrdag-3ql62-ocgoh-ld2ao-tamcv-54e7j-krwgb-2gm4z-oqe")
            .unwrap();

    let (_read_mock, url) = mock(
        "POST",
        format!("/api/v3/subnet/{subnet_id}/read_state").as_str(),
        200,
        NODE_KEYS_UZR34.into(),
        Some("application/cbor"),
    )
    .await;
    let path_label = Label::from_bytes("subnet".as_bytes());
    let agent = make_untimed_agent(&url);
    let cert = agent
        .read_subnet_state_raw(vec![vec![path_label]], subnet_id)
        .await
        .expect("read state failed");
    let new_cert = self_delegate_cert(subnet_id.as_slice(), &cert, 1);
    assert!(matches!(
        agent.verify_for_subnet(&new_cert, subnet_id).unwrap_err(),
        AgentError::CertificateHasTooManyDelegations
    ));
}

// This canister falls inside the canister ranges that NODE_KEYS_UZR34 declares. UZR34 legitimately
// serves it, so the claim is truthful — what matters here is its provenance, not its accuracy.
const CANISTER_IN_SELF_DECLARED_RANGE_OF_UZR34: &str = "rdmx6-jaaaa-aaaaa-aaadq-cai";

// A subnet-scoped `read_state` is answered by the subnet itself, and the NNS-root-signed
// delegation it carries attests only `/subnet/<id>/public_key` and `/time` — never the canister
// ranges, which live in the outer tree the subnet signs itself. `fetch_subnet_by_id` must
// therefore not let ranges of that provenance resolve canisters to subnets.
#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn fetch_subnet_by_id_does_not_index_self_declared_ranges() {
    let subnet_id =
        Principal::from_text("uzr34-akd3s-xrdag-3ql62-ocgoh-ld2ao-tamcv-54e7j-krwgb-2gm4z-oqe")
            .unwrap();
    let canister = Principal::from_text(CANISTER_IN_SELF_DECLARED_RANGE_OF_UZR34).unwrap();

    let (_read_mock, url) = mock(
        "POST",
        format!("/api/v3/subnet/{subnet_id}/read_state").as_str(),
        200,
        NODE_KEYS_UZR34.into(),
        Some("application/cbor"),
    )
    .await;
    let agent = make_untimed_agent(&url);
    let subnet = agent
        .fetch_subnet_by_id(&subnet_id)
        .await
        .expect("fetch_subnet_by_id failed");

    // The subnet does report the range, and we keep reporting it verbatim...
    assert!(subnet.contains_canister(&canister));
    // ...but it must not have been indexed for canister resolution.
    assert!(
        agent
            .subnet_key_cache
            .lock()
            .unwrap()
            .get_subnet_by_canister(&canister)
            .is_none(),
        "self-attested ranges from fetch_subnet_by_id were indexed for canister resolution"
    );
    // The subnet itself is still cached by ID, since its own keys are legitimately attested.
    assert!(agent
        .subnet_key_cache
        .lock()
        .unwrap()
        .get_subnet_by_id(&subnet_id)
        .is_some());

    // So resolving the canister falls through to the canister-scoped path, which validates ranges
    // against the root-signed delegation. That endpoint is not mocked, so this must fail rather
    // than answer out of the cache.
    let err = agent
        .get_subnet_by_canister(&canister)
        .await
        .expect_err("canister resolved out of the subnet-scoped cache");
    assert!(
        !matches!(err, AgentError::CertificateNotAuthorized()),
        "expected a fall-through to the canister-scoped path, got {err:?}"
    );
}

#[cfg_attr(not(target_family = "wasm"), test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
fn subnet_cache_only_routes_root_attested_ranges() {
    use crate::agent::{subnet::Subnet, SubnetCache};
    use rangemap::RangeInclusiveSet;
    use std::collections::HashMap;

    fn subnet_claiming_everything(id: Principal) -> Arc<Subnet> {
        // An over-broad claim spanning the whole canister-ID space. `Principal` orders by length
        // before bytes, so these bounds have to be canister-ID-shaped to cover it.
        let mut canister_ranges = RangeInclusiveSet::new();
        canister_ranges.insert(
            Principal::from_text("rwlgt-iiaaa-aaaaa-aaaaa-cai").unwrap()
                ..=Principal::from_text("37pka-5h777-77777-7777q-cai").unwrap(),
        );
        Arc::new(Subnet {
            id,
            key: vec![],
            node_keys: HashMap::new(),
            canister_ranges,
            subnet_type: None,
        })
    }

    let subnet_id =
        Principal::from_text("uzr34-akd3s-xrdag-3ql62-ocgoh-ld2ao-tamcv-54e7j-krwgb-2gm4z-oqe")
            .unwrap();
    let canister = Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap();
    assert!(subnet_claiming_everything(subnet_id).contains_canister(&canister));

    // Self-attested ranges are cached for lookup by ID, but never for lookup by canister.
    let mut cache = SubnetCache::new();
    cache.insert_subnet_keys_only(subnet_id, subnet_claiming_everything(subnet_id));
    assert!(cache.get_subnet_by_id(&subnet_id).is_some());
    assert!(cache.get_subnet_by_canister(&canister).is_none());

    // Root-attested ranges still resolve, so the fix does not disable the cache.
    let mut cache = SubnetCache::new();
    cache.insert_subnet(subnet_id, subnet_claiming_everything(subnet_id));
    assert_eq!(
        cache.get_subnet_by_canister(&canister).map(|s| s.id()),
        Some(subnet_id)
    );

    // A keys-only insert must not upgrade a range the canister-scoped path never attested, even
    // when the subnet is already in the canister index from an earlier authoritative fetch.
    let mut cache = SubnetCache::new();
    cache.insert_subnet(subnet_id, subnet_claiming_everything(subnet_id));
    cache.insert_subnet_keys_only(subnet_id, subnet_claiming_everything(subnet_id));
    assert!(cache.get_subnet_by_canister(&canister).is_none());
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn retry_ratelimit() {
    let (mut mock, url) = mock(
        "POST",
        "/api/v3/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/query",
        429,
        vec![],
        Some("text/plain"),
    )
    .await;
    let agent = make_agent(&url);
    futures_util::select! {
        _ = agent.query(&"ryjl3-tyaaa-aaaaa-aaaba-cai".parse().unwrap(), "greet").call().fuse() => panic!("did not retry 429"),
        _ = crate::util::sleep(Duration::from_millis(500)).fuse() => {},
    };
    assert_single_mock_count(
        "POST",
        "/api/v3/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/query",
        2,
        &mut mock,
    )
    .await;
}

// The tests below pin what the agent writes and reads as CBOR, and what it reports for CBOR it
// can't read, to the bytes and messages of serde_cbor 0.11.2, so that a change of CBOR codec can't
// change them.

/// The identity with the secret key of test 1 of RFC 8032, section 7.1. Ed25519 signatures are
/// deterministic, so the envelopes it signs are too.
fn rfc8032_identity() -> BasicIdentity {
    let key = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    BasicIdentity::from_raw_key(&key.unwrap().try_into().unwrap())
}

const PINNED_CANISTER: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai";
const PINNED_INGRESS_EXPIRY: u64 = 1_685_570_400_000_000_000;
const PINNED_ARG: &[u8] = b"DIDL\x00\x00";

/// A query to `greet` on `PINNED_CANISTER`, signed by `rfc8032_identity`
const SIGNED_QUERY: &str = concat!(
    "d9d9f7a367636f6e74656e74a66c726571756573745f747970656571756572796e696e6772657373",
    "5f6578706972791b1764595927e9c0006673656e646572581d3d9bdaa34fe81df16699403f3e17d6",
    "030488fc8c9e37ab61036482d2026b63616e69737465725f69644a000000000000000201016b6d65",
    "74686f645f6e616d6565677265657463617267464449444c0000",
    // "sender_pubkey"
    "6d73656e6465725f7075626b6579582c302a300506032b6570032100d75a980182b10ab7d54bfed3",
    "c964073a0ee172f3daa62325af021a68f707511a",
    // "sender_sig"
    "6a73656e6465725f736967584015b7a1337e9c86aaec6c1ecd1a0fb63970b57eb32d4566b13dfe72",
    "cc0da394ee1502357ef9752589b55c6683ad493fc99a41d7ddead0b42963a9284f12541807",
);

/// The same as an update call, with the nonce `nonce-01`
const SIGNED_UPDATE: &str = concat!(
    "d9d9f7a367636f6e74656e74a76c726571756573745f747970656463616c6c656e6f6e6365486e6f",
    "6e63652d30316e696e67726573735f6578706972791b1764595927e9c0006673656e646572581d3d",
    "9bdaa34fe81df16699403f3e17d6030488fc8c9e37ab61036482d2026b63616e69737465725f6964",
    "4a000000000000000201016b6d6574686f645f6e616d6565677265657463617267464449444c0000",
    // "sender_pubkey"
    "6d73656e6465725f7075626b6579582c302a300506032b6570032100d75a980182b10ab7d54bfed3",
    "c964073a0ee172f3daa62325af021a68f707511a",
    // "sender_sig"
    "6a73656e6465725f73696758403ef555e7fe33cae5b63bd241102b0d0b69e5f31644e898b350d381",
    "b8b351066259339bda08811349949571d6c49c44e907773d859bb4e26cbfef13d442bd3e03",
);

/// The request ID of `SIGNED_UPDATE`
const SIGNED_UPDATE_REQUEST_ID: &str =
    "e90063309505dd21a75f7035bac74108b27f36fecae6e3a25b7b24be882f04d2";

/// A request for the status of `SIGNED_UPDATE`, signed by `rfc8032_identity`
const SIGNED_REQUEST_STATUS: &str = concat!(
    "d9d9f7a367636f6e74656e74a46c726571756573745f747970656a726561645f73746174656e696e",
    "67726573735f6578706972791b1764595927e9c0006673656e646572581d3d9bdaa34fe81df16699",
    "403f3e17d6030488fc8c9e37ab61036482d20265706174687381824e726571756573745f73746174",
    "75735820e90063309505dd21a75f7035bac74108b27f36fecae6e3a25b7b24be882f04d2",
    // "sender_pubkey"
    "6d73656e6465725f7075626b6579582c302a300506032b6570032100d75a980182b10ab7d54bfed3",
    "c964073a0ee172f3daa62325af021a68f707511a",
    // "sender_sig"
    "6a73656e6465725f73696758407a5a8a74d8312c6a3d664aa3a8cc980e2d5328448030ce20ddb201",
    "17411fb752cfccb9b2894f53e7050f67245382e59c23646eddbb313ae6af4a171face64a0a",
);

/// `SIGNED_QUERY` sent by the anonymous identity, which signs nothing
const ANONYMOUS_QUERY: &str = concat!(
    "d9d9f7a167636f6e74656e74a66c726571756573745f747970656571756572796e696e6772657373",
    "5f6578706972791b1764595927e9c0006673656e64657241046b63616e69737465725f69644a0000",
    "00000000000201016b6d6574686f645f6e616d6565677265657463617267464449444c0000",
);

#[cfg_attr(not(target_family = "wasm"), test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
fn signed_envelopes() {
    let identity = rfc8032_identity();
    let sender = identity.sender().unwrap();
    let canister_id = Principal::from_text(PINNED_CANISTER).unwrap();
    let sign = |content: &EnvelopeContent, identity: Arc<dyn Identity>| {
        hex::encode(super::sign_envelope(content, identity).unwrap())
    };

    let query = |sender| EnvelopeContent::Query {
        ingress_expiry: PINNED_INGRESS_EXPIRY,
        sender,
        canister_id,
        method_name: "greet".to_string(),
        arg: PINNED_ARG.to_vec(),
        nonce: None,
        sender_info: None,
    };
    assert_eq!(
        sign(&query(sender), Arc::new(rfc8032_identity())),
        SIGNED_QUERY
    );

    let update = EnvelopeContent::Call {
        nonce: Some(b"nonce-01".to_vec()),
        ingress_expiry: PINNED_INGRESS_EXPIRY,
        sender,
        canister_id,
        method_name: "greet".to_string(),
        arg: PINNED_ARG.to_vec(),
        sender_info: None,
    };
    assert_eq!(sign(&update, Arc::new(rfc8032_identity())), SIGNED_UPDATE);
    let request_id = update.to_request_id();
    assert_eq!(request_id.to_string(), SIGNED_UPDATE_REQUEST_ID);

    let request_status = EnvelopeContent::ReadState {
        ingress_expiry: PINNED_INGRESS_EXPIRY,
        sender,
        paths: vec![vec!["request_status".into(), request_id.to_vec().into()]],
    };
    assert_eq!(
        sign(&request_status, Arc::new(rfc8032_identity())),
        SIGNED_REQUEST_STATUS
    );

    assert_eq!(
        sign(&query(Principal::anonymous()), Arc::new(AnonymousIdentity)),
        ANONYMOUS_QUERY
    );

    // With a delegation from another key to `rfc8032_identity`
    let from_key = hex::decode(concat!(
        "302a300506032b6570032100",
        "1111111111111111111111111111111111111111111111111111111111111111",
    ))
    .unwrap();
    let delegated = DelegatedIdentity::new_unchecked(
        from_key.clone(),
        Box::new(rfc8032_identity()),
        vec![SignedDelegation {
            delegation: crate::identity::Delegation {
                pubkey: identity.public_key().unwrap(),
                expiration: 1_700_000_000_000_000_000,
                targets: Some(vec![canister_id]),
                permissions: None,
            },
            signature: vec![0x55; 64],
        }],
    );
    let delegated_query = query(Principal::self_authenticating(&from_key));
    assert_eq!(
        sign(&delegated_query, Arc::new(delegated)),
        [
            "d9d9f7a467636f6e74656e74a66c726571756573745f747970656571756572796e696e6772657373",
            "5f6578706972791b1764595927e9c0006673656e646572581d0f11d1806fc5973e48f1b8ebbea37f",
            "11fc82be7242a240959af5e5e8026b63616e69737465725f69644a000000000000000201016b6d65",
            "74686f645f6e616d6565677265657463617267464449444c0000",
            // "sender_pubkey": `from_key`
            "6d73656e6465725f7075626b6579582c302a300506032b6570032100",
            &"11".repeat(32),
            // "sender_sig"
            "6a73656e6465725f736967584036ab20ccfd187d9a80be5ae1f8aab2f344b8562619d73005a5c7d1",
            "5b23b69e2ae04da895404dc3121d2cbf5d6ae12b263acdb7fe73794eb637a82584953b3e01",
            // "sender_delegation"
            "7173656e6465725f64656c65676174696f6e81a26a64656c65676174696f6ea3667075626b657958",
            "2c302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a",
            "68f707511a6a65787069726174696f6e1b17979cfe362a00006774617267657473814a0000000000",
            "0000020101697369676e61747572655840",
            &"55".repeat(64),
        ]
        .concat()
    );

    // They are read back as what they were made from
    let (arg, expiry) = (PINNED_ARG, PINNED_INGRESS_EXPIRY);
    let inspect_query = |sender, method_name, hex| {
        let bytes = hex::decode(hex).unwrap();
        signed_query_inspect(sender, canister_id, method_name, arg, expiry, bytes)
    };
    inspect_query(sender, "greet", SIGNED_QUERY).unwrap();
    inspect_query(Principal::anonymous(), "greet", ANONYMOUS_QUERY).unwrap();
    assert_eq!(
        inspect_query(sender, "hello", SIGNED_QUERY),
        Err(AgentError::CallDataMismatch {
            field: "method_name".to_string(),
            value_arg: "hello".to_string(),
            value_cbor: "greet".to_string(),
        })
    );
    let bytes = hex::decode(SIGNED_UPDATE).unwrap();
    signed_update_inspect(sender, canister_id, "greet", arg, expiry, bytes).unwrap();
    let bytes = hex::decode(SIGNED_REQUEST_STATUS).unwrap();
    signed_request_status_inspect(sender, &request_id, expiry, bytes).unwrap();

    // The agent's builders sign the same bytes
    let agent = Agent::builder()
        .with_url("http://localhost")
        .with_identity(rfc8032_identity())
        .with_nonce_factory(NonceFactory::from_iterator(Box::new(std::iter::repeat(
            b"nonce-01".to_vec(),
        ))))
        .build()
        .unwrap();
    let expire_at = time::OffsetDateTime::from_unix_timestamp_nanos(expiry.into()).unwrap();
    let signed_query = agent
        .query(&canister_id, "greet")
        .with_arg(arg)
        .expire_at(expire_at)
        .sign()
        .unwrap();
    assert_eq!(hex::encode(signed_query.signed_query), SIGNED_QUERY);
    let signed_update = agent
        .update(&canister_id, "greet")
        .with_arg(arg)
        .expire_at(expire_at)
        .sign()
        .unwrap();
    assert_eq!(hex::encode(signed_update.signed_update), SIGNED_UPDATE);
    assert_eq!(signed_update.request_id, request_id);
}

#[cfg_attr(not(target_family = "wasm"), test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
fn unreadable_envelopes() {
    // What the agent reports in full, since `AgentError`'s `==` compares the `Debug` output
    let sender = Principal::anonymous();
    let canister_id = Principal::from_text(PINNED_CANISTER).unwrap();
    for (hex, message, debug) in [
        (
            "".to_string(),
            "EOF while parsing a value",
            "ErrorImpl { code: EofWhileParsingValue, offset: 0 }",
        ),
        (
            "d9d9f7".to_string(),
            "EOF while parsing a value at offset 3",
            "ErrorImpl { code: EofWhileParsingValue, offset: 3 }",
        ),
        (
            "d9d9f7a167636f6e74656e74".to_string(),
            "EOF while parsing a value at offset 12",
            "ErrorImpl { code: EofWhileParsingValue, offset: 12 }",
        ),
        (
            format!("{ANONYMOUS_QUERY}00"),
            "trailing data at offset 118",
            "ErrorImpl { code: TrailingData, offset: 118 }",
        ),
        (
            "ff".to_string(),
            "unexpected code at offset 1",
            "ErrorImpl { code: UnexpectedCode, offset: 1 }",
        ),
        (
            "1c".to_string(),
            "unassigned type at offset 1",
            "ErrorImpl { code: UnassignedCode, offset: 1 }",
        ),
        (
            "a162c328a0".to_string(),
            "invalid UTF-8 at offset 2",
            "ErrorImpl { code: InvalidUtf8, offset: 2 }",
        ),
        (
            "01".to_string(),
            "invalid type: integer `1`, expected struct Envelope",
            "ErrorImpl { code: Message(\"invalid type: integer `1`, expected struct Envelope\"), offset: 0 }",
        ),
        (
            "a0".to_string(),
            "missing field `content`",
            "ErrorImpl { code: Message(\"missing field `content`\"), offset: 0 }",
        ),
        (
            "a167636f6e74656e74a16c726571756573745f7479706563666f6f".to_string(),
            "unknown variant `foo`, expected one of `call`, `read_state`, `query`",
            "ErrorImpl { code: Message(\"unknown variant `foo`, expected one of `call`, `read_state`, `query`\"), offset: 0 }",
        ),
    ] {
        let err = signed_query_inspect(
            sender,
            canister_id,
            "greet",
            PINNED_ARG,
            PINNED_INGRESS_EXPIRY,
            hex::decode(&hex).unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("Invalid CBOR data, could not deserialize: {message}"),
            "{hex}"
        );
        assert_eq!(format!("{err:?}"), format!("InvalidCborData({debug})"), "{hex}");
    }
}

#[cfg_attr(not(target_family = "wasm"), tokio::test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
async fn status_responses() {
    async fn status(hex: &str) -> Result<Status, AgentError> {
        let (_mock, url) = mock(
            "GET",
            "/api/v2/status",
            200,
            hex::decode(hex).unwrap(),
            Some("application/cbor"),
        )
        .await;
        make_agent(&url).status().await
    }
    let string = |s: &str| Box::new(Value::String(s.to_string()));

    // As icp-api.io answered on 2026-12-10
    let root_key = crate::agent::IC_ROOT_KEY.to_vec();
    assert_eq!(
        status(concat!(
            "d9d9f7a268726f6f745f6b6579588530818230",
            "1d060d2b0601040182dc7c0503010201060c2b0601040182dc7c05030201036100814c0e6ec71fab",
            "583b08bd81373c255c3c371b2e84863c98a4f1e08b74235d14fb5d9c0cd546d9685f913a0c0b2cc5",
            "341583bf4b4392e467db96d65b9bb4cb717112f8472e0d5a4d14505ffd7484b01291091c5f87b988",
            "83463f98091a0baaae757265706c6963615f6865616c74685f737461747573676865616c746879",
        ))
        .await,
        Ok(Status {
            impl_version: None,
            replica_health_status: Some("healthy".to_string()),
            root_key: Some(root_key.clone()),
            values: BTreeMap::from([
                ("root_key".to_string(), Box::new(Value::Bytes(root_key))),
                ("replica_health_status".to_string(), string("healthy")),
            ]),
        })
    );

    // Every kind of value that `Status` keeps. Integers are cast to i64, and tags are dropped.
    assert_eq!(
        status(concat!(
            "d9d9f7a96e69635f6170695f76657273696f6e66302e31382e306c696d706c5f76657273696f6e65",
            "302e392e30757265706c6963615f6865616c74685f737461747573676865616c74687968726f6f74",
            "5f6b657943010203706365727469666965645f6865696768741a075bcd1565666c61677383f5f4f6",
            "686e65676174697665386364687567651bffffffffffffffff666e6573746564a201636f6e656374",
            "776fd820781c68747470733a2f2f696e7465726e6574636f6d70757465722e6f7267",
        ))
        .await,
        Ok(Status {
            impl_version: Some("0.9.0".to_string()),
            replica_health_status: Some("healthy".to_string()),
            root_key: Some(vec![1, 2, 3]),
            values: BTreeMap::from([
                ("ic_api_version".to_string(), string("0.18.0")),
                ("impl_version".to_string(), string("0.9.0")),
                ("replica_health_status".to_string(), string("healthy")),
                (
                    "root_key".to_string(),
                    Box::new(Value::Bytes(vec![1, 2, 3]))
                ),
                (
                    "certified_height".to_string(),
                    Box::new(Value::Integer(123_456_789)),
                ),
                (
                    "flags".to_string(),
                    Box::new(Value::Vec(vec![
                        Value::Bool(true),
                        Value::Bool(false),
                        Value::Null,
                    ])),
                ),
                ("negative".to_string(), Box::new(Value::Integer(-100))),
                ("huge".to_string(), Box::new(Value::Integer(-1))),
                (
                    "nested".to_string(),
                    Box::new(Value::Map(BTreeMap::from([
                        ("1".to_string(), string("one")),
                        ("two".to_string(), string("https://internetcomputer.org")),
                    ]))),
                ),
            ]),
        })
    );

    // A float, a key that is neither text nor an integer, or something other than a map
    for hex in [
        "d9d9f7a2757265706c6963615f6865616c74685f737461747573676865616c746879646c6f6164f93800",
        "a1416b6176",
        "d9d9f781676865616c746879",
    ] {
        assert_eq!(
            status(hex).await,
            Err(AgentError::InvalidReplicaStatus),
            "{hex}"
        );
    }

    // A map that ends before its first entry
    let err = status("d9d9f7a1").await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "Invalid CBOR data, could not deserialize: EOF while parsing a value at offset 4"
    );
    assert_eq!(
        format!("{err:?}"),
        "InvalidCborData(ErrorImpl { code: EofWhileParsingValue, offset: 4 })"
    );
}

#[cfg_attr(not(target_family = "wasm"), test)]
#[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
fn recorded_certificates() {
    use serde_cbor_2::{from_slice, Serializer};

    fn tagged<T: serde::Serialize>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut serializer = Serializer::new(&mut bytes);
        serializer.self_describe().unwrap();
        value.serialize(&mut serializer).unwrap();
        bytes
    }

    // The recorded responses are read as certificates with these root hashes, signed with
    // delegations from these subnets, and written back as the same bytes
    for (response, root_hash, subnet_id, delegation_root_hash) in [
        (
            REQ_WITH_DELEGATED_CERT_RESPONSE,
            "d3b2c4dd9d5284289524e749a413f1e38f36bd48e321ee0a59717feb2ea2d0b7",
            "d77b2a2f7199b9a8aec93fe6fb588661358cf12223e9a3af7b4ebac402",
            "43e38245d0f5a7172d699757547107b42f9860e4e0e980694fbe046d93e6615f",
        ),
        (
            PRUNED_RANGES,
            "d3b2c4dd9d5284289524e749a413f1e38f36bd48e321ee0a59717feb2ea2d0b7",
            "d77b2a2f7199b9a8aec93fe6fb588661358cf12223e9a3af7b4ebac402",
            "43e38245d0f5a7172d699757547107b42f9860e4e0e980694fbe046d93e6615f",
        ),
        (
            DELEGATED_CERT_SUBNET_RANGES,
            "b294b418b11ebe5dd7dd1dcb099e4e0372b9a42aef7a7a37fb4f25667d705ea9",
            "d77b2a2f7199b9a8aec93fe6fb588661358cf12223e9a3af7b4ebac402",
            "e6c01e909b4923345ce5970962bcfe3004bfd8474a21dae28f50692502f46d90",
        ),
        (
            SUBNET_224OD,
            "ba07784f1508660b189ff815ac395d9aea7a17a202de916b9fe4103f31ab7f70",
            "0f033c5125db4f6b32e426268df663a5ce98fe3b531d962e1a7a87fa02",
            "a0761a0b470608aa796b8e037860c5e124dbc39a957d63fa6c1ec01904ea663b",
        ),
        (
            NODE_KEYS_UZR34,
            "25d23e355916698976d8f0e57b54fb0518875158cfffc6daac4d954808bb56e9",
            "43dcaf1180db82fda708ce3ac7a03a6060abde13e9546c60e8cce65d02",
            "e4e09b9a8bf291c64563671c8ba8589e9b1a8c8343e45dac19a0173735a6fae3",
        ),
        (
            include_bytes!("agent_test/o3ow2_subnet_key.bin"),
            "b9965de3e2f0619db63a36e206c63b6c14ca717713915c4003c7f27c1c0860c6",
            "0f033c5125db4f6b32e426268df663a5ce98fe3b531d962e1a7a87fa02",
            "2c683b864f4d195dcdf3be19ee7a954fb594fe25d99c576c26f124b9d7097369",
        ),
    ] {
        let read_state: ReadStateResponse = from_slice(response).unwrap();
        assert_eq!(tagged(&read_state), response);
        let cert: Certificate = from_slice(&read_state.certificate).unwrap();
        assert_eq!(tagged(&cert), read_state.certificate);
        assert_eq!(hex::encode(cert.tree.digest()), root_hash);
        let delegation = cert.delegation.unwrap();
        assert_eq!(hex::encode(&delegation.subnet_id), subnet_id);
        let delegation_cert: Certificate = from_slice(&delegation.certificate).unwrap();
        assert_eq!(tagged(&delegation_cert), delegation.certificate);
        assert_eq!(
            hex::encode(delegation_cert.tree.digest()),
            delegation_root_hash
        );
    }

    // The certificate in the delegation of this recording has `"delegation": null`, which
    // `Certificate` doesn't accept
    let read_state: ReadStateResponse = from_slice(DELEGATED_CERT_SUBNET_RANGES_PRUNED).unwrap();
    let cert: Certificate = from_slice(&read_state.certificate).unwrap();
    let err = from_slice::<Certificate>(&cert.delegation.unwrap().certificate).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid type: null, expected struct Delegation"
    );
}

#[cfg(not(target_family = "wasm"))]
mod mock {

    use std::collections::HashMap;

    use mockito::{Mock, Server, ServerGuard};

    pub async fn mock(
        method: &str,
        path: &str,
        status_code: u16,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> ((ServerGuard, HashMap<String, Mock>), String) {
        let mut server = Server::new_async().await;
        let mut mock = server
            .mock(method, path)
            .with_status(status_code as _)
            .with_body(body);
        if let Some(content_type) = content_type {
            mock = mock.with_header("Content-Type", content_type);
        }
        let mock = mock.create_async().await;
        let url = server.url();
        (
            (server, HashMap::from([(format!("{method} {path}"), mock)])),
            url,
        )
    }

    pub async fn mock_additional(
        orig: &mut (ServerGuard, HashMap<String, Mock>),
        method: &str,
        path: &str,
        status_code: u16,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) {
        let mut mock = orig
            .0
            .mock(method, path)
            .with_status(status_code as _)
            .with_body(body);
        if let Some(content_type) = content_type {
            mock = mock.with_header("Content-Type", content_type);
        }
        orig.1
            .insert(format!("{method} {path}"), mock.create_async().await);
    }

    pub async fn assert_mock((_, mocks): (ServerGuard, HashMap<String, Mock>)) {
        for mock in mocks.values() {
            mock.assert_async().await;
        }
    }

    pub async fn assert_single_mock(
        method: &str,
        path: &str,
        (_, mocks): &(ServerGuard, HashMap<String, Mock>),
    ) {
        mocks[&format!("{method} {path}")].assert_async().await;
    }

    pub async fn assert_single_mock_count(
        method: &str,
        path: &str,
        n: usize,
        (_, mocks): &mut (ServerGuard, HashMap<String, Mock>),
    ) {
        let k = format!("{method} {path}");
        let mut mock = mocks.remove(&k).unwrap();
        mock = mock.expect_at_least(n);
        mock.assert_async().await;
        mocks.insert(k, mock);
    }
}

#[cfg(all(target_family = "wasm", feature = "wasm-bindgen"))]
mod mock {
    use js_sys::*;
    use reqwest::Client;
    use serde::Serialize;
    use std::collections::HashMap;
    use wasm_bindgen::{prelude::*, JsCast};
    use wasm_bindgen_futures::JsFuture;
    use web_sys::*;

    #[wasm_bindgen(module = "/http_mock_service_worker.js")]
    extern "C" {}

    #[derive(Debug, Serialize)]
    struct MockConfig {
        pub kind: String,
        pub method: String,
        pub path: String,
        pub status_code: u16,
        pub headers: Option<HashMap<String, String>>,
        pub body: Vec<u8>,
    }

    pub async fn mock(
        method: &str,
        path: &str,
        status_code: u16,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> (String, String) {
        let swc = window().unwrap().navigator().service_worker();
        let registration: ServiceWorkerRegistration =
            JsFuture::from(swc.register("/http_mock_service_worker.js"))
                .await
                .unwrap()
                .unchecked_into();
        JsFuture::from(swc.ready().unwrap()).await.unwrap();
        let sw = registration.active().unwrap();
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let nonce = hex::encode(nonce);
        let config = MockConfig {
            kind: "config".into(),
            method: method.into(),
            path: path.into(),
            status_code,
            body,
            headers: content_type.map(|c| HashMap::from([("Content-Type".into(), c.into())])),
        };
        if sw.state() == ServiceWorkerState::Activating {
            JsFuture::from(Promise::new(&mut |rs, _| sw.set_onstatechange(Some(&rs))))
                .await
                .unwrap();
        }
        Client::new()
            .post(&format!("http://mock_configure/{nonce}"))
            .json(&config)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        (nonce.clone(), format!("http://mock_{}/", nonce))
    }

    pub async fn mock_additional(
        orig: &mut String,
        method: &str,
        path: &str,
        status_code: u16,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) {
        let config = MockConfig {
            kind: "config".into(),
            method: method.into(),
            path: path.into(),
            status_code,
            body,
            headers: content_type.map(|c| HashMap::from([("Content-Type".into(), c.into())])),
        };
        Client::new()
            .post(&format!("http://mock_configure/{orig}"))
            .json(&config)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    async fn get_hits(nonce: &str) -> HashMap<String, i64> {
        Client::new()
            .get(&format!("http://mock_assert/{}", nonce))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    pub async fn assert_mock(nonce: String) {
        let hits = get_hits(&nonce).await;
        assert!(
            hits.values().all(|x| *x > 0),
            "some mocked routes were never hit: {hits:?}"
        );
    }

    pub async fn assert_single_mock(method: &str, path: &str, nonce: &String) {
        let hits = get_hits(nonce).await;
        assert!(hits[&format!("{method} {path}")] > 0);
    }

    pub async fn assert_single_mock_count(method: &str, path: &str, n: usize, nonce: &mut String) {
        let hits = get_hits(&*nonce).await;
        assert!(hits[&format!("{method} {path}")] >= n as i64);
    }
}
