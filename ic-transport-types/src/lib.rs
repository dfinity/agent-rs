//! Types related to the [HTTP transport](https://internetcomputer.org/docs/current/references/ic-interface-spec#http-interface)
//! for the [Internet Computer](https://internetcomputer.org). Primarily used through [`ic-agent`](https://docs.rs/ic-agent).

#![warn(missing_docs, missing_debug_implementations)]
#![deny(elided_lifetimes_in_paths)]

use std::borrow::Cow;

use candid::{CandidType, Principal};
use ic_certification::Label;
pub use request_id::{to_request_id, RequestId, RequestIdError};
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use thiserror::Error;

mod request_id;
pub mod signed;

/// Canister-certified sender information attached to a request envelope.
///
/// `sig` must be a canister signature (domain separator `\x0Eic-sender-info`) over the `info`
/// field, verifiable using the envelope's `sender_pubkey` as the canister sig public key.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SenderInfo {
    /// The sender information to be passed to the canister.
    #[serde(with = "serde_bytes")]
    pub info: Vec<u8>,
    /// The principal (as raw bytes) of the canister that signed the info.
    #[serde(with = "serde_bytes")]
    pub signer: Vec<u8>,
    /// A canister signature over `\x0Eic-sender-info || info`.
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

/// The authentication envelope, containing the contents and their signature. This struct can be passed to `Agent`'s
/// `*_signed` methods via [`encode_bytes`](Envelope::encode_bytes).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct Envelope<'a> {
    /// The data that is signed by the caller.
    pub content: Cow<'a, EnvelopeContent>,
    /// The public key of the self-signing principal this request is from.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub sender_pubkey: Option<Vec<u8>>,
    /// A cryptographic signature authorizing the request. Not necessarily made by `sender_pubkey`; when delegations are involved,
    /// `sender_sig` is the tail of the delegation chain, and `sender_pubkey` is the head.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
    pub sender_sig: Option<Vec<u8>>,
    /// The chain of delegations connecting `sender_pubkey` to `sender_sig`, and in that order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_delegation: Option<Vec<SignedDelegation>>,
}

impl Envelope<'_> {
    /// Convert the authentication envelope to the format expected by the IC HTTP interface. The result can be passed to `Agent`'s `*_signed` methods.
    pub fn encode_bytes(&self) -> Vec<u8> {
        let mut serializer = serde_cbor_2::Serializer::new(Vec::new());
        serializer.self_describe().unwrap();
        self.serialize(&mut serializer)
            .expect("infallible Envelope::serialize");
        serializer.into_inner()
    }
}

/// The content of an IC ingress message, not including any signature information.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "request_type", rename_all = "snake_case")]
pub enum EnvelopeContent {
    /// A replicated call to a canister method, whether update or query.
    Call {
        /// A random series of bytes to uniquely identify this message.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
        nonce: Option<Vec<u8>>,
        /// A nanosecond timestamp after which this request is no longer valid.
        ingress_expiry: u64,
        /// The principal that is sending this request.
        sender: Principal,
        /// The ID of the canister to be called.
        canister_id: Principal,
        /// The name of the canister method to be called.
        method_name: String,
        /// The argument to pass to the canister method.
        #[serde(with = "serde_bytes")]
        arg: Vec<u8>,
        /// Canister-certified sender information. See [`SenderInfo`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_info: Option<SenderInfo>,
    },
    /// A request for information from the [IC state tree](https://internetcomputer.org/docs/current/references/ic-interface-spec#state-tree).
    ReadState {
        /// A nanosecond timestamp after which this request is no longer valid.
        ingress_expiry: u64,
        /// The principal that is sending this request.
        sender: Principal,
        /// A list of paths within the state tree to fetch.
        paths: Vec<Vec<Label>>,
    },
    /// An unreplicated call to a canister query method.
    Query {
        /// A nanosecond timestamp after which this request is no longer valid.
        ingress_expiry: u64,
        /// The principal that is sending this request.
        sender: Principal,
        /// The ID of the canister to be called.
        canister_id: Principal,
        /// The name of the canister method to be called.
        method_name: String,
        /// The argument to pass to the canister method.
        #[serde(with = "serde_bytes")]
        arg: Vec<u8>,
        /// A random series of bytes to uniquely identify this message.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_bytes")]
        nonce: Option<Vec<u8>>,
        /// Canister-certified sender information. See [`SenderInfo`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_info: Option<SenderInfo>,
    },
}

impl EnvelopeContent {
    /// Returns the `ingress_expiry` field common to all variants.
    pub fn ingress_expiry(&self) -> u64 {
        let (Self::Call { ingress_expiry, .. }
        | Self::Query { ingress_expiry, .. }
        | Self::ReadState { ingress_expiry, .. }) = self;
        *ingress_expiry
    }
    /// Returns the `sender` field common to all variants.
    pub fn sender(&self) -> &Principal {
        let (Self::Call { sender, .. }
        | Self::Query { sender, .. }
        | Self::ReadState { sender, .. }) = self;
        sender
    }
    /// Converts the envelope content to a request ID.
    ///
    /// Equivalent to calling [`to_request_id`], but infallible.
    pub fn to_request_id(&self) -> RequestId {
        to_request_id(self)
            .expect("to_request_id::<EnvelopeContent> should always succeed but did not")
    }
}

/// The response from a request to the `read_state` endpoint.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReadStateResponse {
    /// A [certificate](https://internetcomputer.org/docs/current/references/ic-interface-spec#certificate), containing
    /// part of the system state tree as well as a signature to verify its authenticity.
    /// Use the [`ic-certification`](https://docs.rs/ic-certification) crate to process it.
    #[serde(with = "serde_bytes")]
    pub certificate: Vec<u8>,
}

/// The parsed response from a request to the v3 `call` endpoint. A request to the `call` endpoint.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TransportCallResponse {
    /// The IC responded with a certified response.
    Replied {
        /// The CBOR serialized certificate for the call response.
        #[serde(with = "serde_bytes")]
        certificate: Vec<u8>,
    },

    /// The replica responded with a non replicated rejection.
    NonReplicatedRejection(RejectResponse),

    /// The replica timed out the sync request, but forwarded the ingress message
    /// to the canister. The request id should be used to poll for the response
    /// The status of the request must be polled.
    Accepted,
}

/// The response from a request to the `call` endpoint.
#[derive(Debug, PartialEq, Eq, Clone, Hash)]
pub enum CallResponse<Out> {
    /// The call completed, and the response is available.
    Response(Out),
    /// The replica timed out the update call, and the request id should be used to poll for the response
    /// using the `Agent::wait` method.
    Poll(RequestId),
}

impl<Out> CallResponse<Out> {
    /// Maps the inner value, if this is `Response`.
    #[inline]
    pub fn map<Out2>(self, f: impl FnOnce(Out) -> Out2) -> CallResponse<Out2> {
        match self {
            Self::Poll(p) => CallResponse::Poll(p),
            Self::Response(r) => CallResponse::Response(f(r)),
        }
    }
}

impl<T, E> CallResponse<Result<T, E>> {
    /// Extracts an inner `Result`, if this is `Response`.
    #[inline]
    pub fn transpose(self) -> Result<CallResponse<T>, E> {
        match self {
            Self::Poll(p) => Ok(CallResponse::Poll(p)),
            Self::Response(r) => r.map(CallResponse::Response),
        }
    }
}

impl<T> CallResponse<Option<T>> {
    /// Extracts an inner `Option`, if this is `Response`.
    #[inline]
    pub fn transpose(self) -> Option<CallResponse<T>> {
        match self {
            Self::Poll(p) => Some(CallResponse::Poll(p)),
            Self::Response(r) => r.map(CallResponse::Response),
        }
    }
}

impl<T> CallResponse<(T,)> {
    /// Extracts the inner value of a 1-tuple, if this is `Response`.
    #[inline]
    pub fn detuple(self) -> CallResponse<T> {
        match self {
            Self::Poll(p) => CallResponse::Poll(p),
            Self::Response(r) => CallResponse::Response(r.0),
        }
    }
}

/// Possible responses to a query call.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum QueryResponse {
    /// The request was successfully replied to.
    Replied {
        /// The reply from the canister.
        reply: ReplyResponse,

        /// The list of node signatures.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        signatures: Vec<NodeSignature>,
    },
    /// The request was rejected.
    Rejected {
        /// The rejection from the canister.
        #[serde(flatten)]
        reject: RejectResponse,

        /// The list of node signatures.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        signatures: Vec<NodeSignature>,
    },
}

impl QueryResponse {
    /// Returns the signable form of the query response, as described in
    /// [the spec](https://internetcomputer.org/docs/current/references/ic-interface-spec#http-query).
    /// This is what is signed in the `signatures` fields.
    pub fn signable(&self, request_id: RequestId, timestamp: u64) -> Vec<u8> {
        #[derive(Serialize)]
        #[serde(tag = "status", rename_all = "snake_case")]
        enum QueryResponseSignable<'a> {
            Replied {
                reply: &'a ReplyResponse, // polyfill until hash_of_map is figured out
                request_id: RequestId,
                timestamp: u64,
            },
            Rejected {
                reject_code: RejectCode,
                reject_message: &'a String,
                #[serde(default)]
                error_code: Option<&'a String>,
                request_id: RequestId,
                timestamp: u64,
            },
        }
        let response = match self {
            Self::Replied { reply, .. } => QueryResponseSignable::Replied {
                reply,
                request_id,
                timestamp,
            },
            Self::Rejected { reject, .. } => QueryResponseSignable::Rejected {
                error_code: reject.error_code.as_ref(),
                reject_code: reject.reject_code,
                reject_message: &reject.reject_message,
                request_id,
                timestamp,
            },
        };
        let mut signable = Vec::with_capacity(44);
        signable.extend_from_slice(b"\x0Bic-response");
        signable.extend_from_slice(to_request_id(&response).unwrap().as_slice());
        signable
    }

    /// Helper function to get the signatures field present in both variants.
    pub fn signatures(&self) -> &[NodeSignature] {
        let (Self::Rejected { signatures, .. } | Self::Replied { signatures, .. }) = self;
        signatures
    }
}

/// An IC execution error received from the replica.
#[derive(Debug, Clone, Serialize, Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct RejectResponse {
    /// The [reject code](https://internetcomputer.org/docs/current/references/ic-interface-spec#reject-codes) returned by the replica.
    pub reject_code: RejectCode,
    /// The rejection message.
    pub reject_message: String,
    /// The optional [error code](https://internetcomputer.org/docs/current/references/ic-interface-spec#error-codes) returned by the replica.
    #[serde(default)]
    pub error_code: Option<String>,
}

/// See the [interface spec](https://internetcomputer.org/docs/current/references/ic-interface-spec#reject-codes).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize_repr, Deserialize_repr, Ord, PartialOrd,
)]
#[repr(u8)]
pub enum RejectCode {
    /// Fatal system error, retry unlikely to be useful
    SysFatal = 1,
    /// Transient system error, retry might be possible.
    SysTransient = 2,
    /// Invalid destination (e.g. canister/account does not exist)
    DestinationInvalid = 3,
    /// Explicit reject by the canister.
    CanisterReject = 4,
    /// Canister error (e.g., trap, no response)
    CanisterError = 5,
}

impl TryFrom<u64> for RejectCode {
    type Error = InvalidRejectCodeError;

    fn try_from(value: u64) -> Result<Self, InvalidRejectCodeError> {
        match value {
            1 => Ok(RejectCode::SysFatal),
            2 => Ok(RejectCode::SysTransient),
            3 => Ok(RejectCode::DestinationInvalid),
            4 => Ok(RejectCode::CanisterReject),
            5 => Ok(RejectCode::CanisterError),
            _ => Err(InvalidRejectCodeError(value)),
        }
    }
}

/// Error returned from `RejectCode::try_from`.
#[derive(Debug, Error)]
#[error("Invalid reject code {0}")]
pub struct InvalidRejectCodeError(pub u64);

/// The response of `/api/v3/canister/<effective_canister_id>/read_state` with `request_status` request type.
///
/// See [the HTTP interface specification](https://internetcomputer.org/docs/current/references/ic-interface-spec#http-call-overview) for more details.
#[derive(Debug, Ord, PartialOrd, Eq, PartialEq, Clone)]
pub enum RequestStatusResponse {
    /// The status of the request is unknown.
    Unknown,
    /// The request has been received, and will probably get processed.
    Received,
    /// The request is currently being processed.
    Processing,
    /// The request has been successfully replied to.
    Replied(ReplyResponse),
    /// The request has been rejected.
    Rejected(RejectResponse),
    /// The call has been completed, and it has been long enough that the reply/reject data has been purged, but the call has not expired yet.
    Done,
}

/// A successful reply to a canister call.
#[derive(Debug, Ord, PartialOrd, Eq, PartialEq, Clone, Serialize, Deserialize)]
pub struct ReplyResponse {
    /// The reply message, likely Candid-encoded.
    #[serde(with = "serde_bytes")]
    pub arg: Vec<u8>,
}

/// A delegation from one key to another.
///
/// If key A signs a delegation containing key B, then key B may be used to
/// authenticate as key A's corresponding principal(s).
#[derive(Debug, Clone, CandidType, Serialize, Deserialize)]
pub struct Delegation {
    /// The delegated-to key.
    #[serde(with = "serde_bytes")]
    pub pubkey: Vec<u8>,
    /// A nanosecond timestamp after which this delegation is no longer valid.
    pub expiration: u64,
    /// If present, this delegation only applies to requests sent to one of these canisters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<Principal>>,
    /// If present, this delegation only applies to the specified kinds of requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<DelegationPermissions>,
}

/// The kinds of requests a [`Delegation`] permits.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, CandidType, Serialize, Deserialize)]
pub enum DelegationPermissions {
    /// Only query calls and `read_state` requests are permitted.
    #[serde(rename = "queries")]
    Queries,
    /// All request types are permitted.
    #[serde(rename = "all")]
    All,
}

const IC_REQUEST_DELEGATION_DOMAIN_SEPARATOR: &[u8] = b"\x1Aic-request-auth-delegation";

impl Delegation {
    /// Returns the signable form of the delegation, by running it through [`to_request_id`]
    /// and prepending `\x1Aic-request-auth-delegation` to the result.
    pub fn signable(&self) -> Vec<u8> {
        let hash = to_request_id(self).unwrap();
        let mut bytes = Vec::with_capacity(59);
        bytes.extend_from_slice(IC_REQUEST_DELEGATION_DOMAIN_SEPARATOR);
        bytes.extend_from_slice(hash.as_slice());
        bytes
    }
}

/// A [`Delegation`] that has been signed by an [`Identity`](https://docs.rs/ic-agent/latest/ic_agent/trait.Identity.html).
#[derive(Debug, Clone, CandidType, Serialize, Deserialize)]
pub struct SignedDelegation {
    /// The signed delegation.
    pub delegation: Delegation,
    /// The signature for the delegation.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// A response signature from an individual node.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeSignature {
    /// The timestamp that the signature was created at.
    pub timestamp: u64,
    /// The signature.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// The ID of the  node.
    pub identity: Principal,
}

/// A list of subnet metrics.
#[derive(Debug, Copy, Clone, Serialize, Deserialize)]
pub struct SubnetMetrics {
    /// The number of canisters on this subnet.
    pub num_canisters: u64,
    /// The total size of the state in bytes taken by canisters on this subnet since this subnet was created.
    pub canister_state_bytes: u64,
    /// The total number of cycles consumed by all current and deleted canisters on this subnet.
    #[serde(with = "map_u128")]
    pub consumed_cycles_total: u128,
    /// The total number of transactions processed on this subnet since this subnet was created.
    pub update_transactions_total: u64,
}

mod map_u128 {
    use serde::{
        de::{Error, IgnoredAny, MapAccess, Visitor},
        ser::SerializeMap,
        Deserializer, Serializer,
    };
    use std::fmt;

    pub fn serialize<S: Serializer>(val: &u128, s: S) -> Result<S::Ok, S::Error> {
        let low = *val & u64::MAX as u128;
        let high = *val >> 64;
        let mut map = s.serialize_map(Some(2))?;
        map.serialize_entry(&0, &low)?;
        map.serialize_entry(&1, &(high != 0).then_some(high))?;
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        d.deserialize_map(MapU128Visitor)
    }

    struct MapU128Visitor;

    impl<'de> Visitor<'de> for MapU128Visitor {
        type Value = u128;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map of low and high")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let (_, low): (IgnoredAny, u64) = map
                .next_entry()?
                .ok_or_else(|| A::Error::missing_field("0"))?;
            let opt: Option<(IgnoredAny, Option<u64>)> = map.next_entry()?;
            let high = opt.and_then(|x| x.1).unwrap_or(0);
            Ok(((high as u128) << 64) | low as u128)
        }
    }
}

#[cfg(test)]
mod tests {
    //! The bytes below are the ones that serde_cbor 0.11.2 writes. The IC computes the request
    //! ID, which the sender signs, from the content it decodes from an envelope, so a change of
    //! CBOR codec must keep both the bytes that are sent and what they are decoded to.

    use super::*;
    use serde_cbor_2::{from_slice, to_vec};

    /// Asserts that [`Envelope::encode_bytes`] writes `envelope` as the bytes in `hex`, and that
    /// these are read back as the same envelope, whose content has the same request ID.
    #[track_caller]
    fn assert_envelope_encoded_as(envelope: &Envelope<'_>, hex: &str) {
        assert_eq!(hex::encode(envelope.encode_bytes()), hex, "{envelope:?}");
        assert_envelope_decoded_from(hex, envelope);
    }

    /// Asserts that the bytes in `hex` are read as `envelope`, and that its content has the same
    /// request ID. `Envelope` doesn't implement `PartialEq`, so this compares the `Debug` output.
    #[track_caller]
    fn assert_envelope_decoded_from(hex: &str, envelope: &Envelope<'_>) {
        let decoded: Envelope<'_> = from_slice(&hex::decode(hex).unwrap()).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{envelope:?}"), "{hex}");
        assert_eq!(
            decoded.content.to_request_id(),
            envelope.content.to_request_id()
        );
    }

    /// Asserts that `value` is written as the bytes in `hex`, and that these are read back as
    /// `value`. Most of these types don't implement `PartialEq`, so this compares the `Debug`
    /// output.
    #[track_caller]
    fn assert_encoded_as<T>(value: &T, hex: &str)
    where
        T: Serialize + serde::de::DeserializeOwned + std::fmt::Debug,
    {
        assert_eq!(hex::encode(to_vec(value).unwrap()), hex, "{value:?}");
        assert_decoded_from(hex, value);
    }

    #[track_caller]
    fn assert_decoded_from<T>(hex: &str, value: &T)
    where
        T: serde::de::DeserializeOwned + std::fmt::Debug,
    {
        let decoded: T = from_slice(&hex::decode(hex).unwrap()).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{value:?}"), "{hex}");
    }

    fn unsigned(content: &EnvelopeContent) -> Envelope<'_> {
        Envelope {
            content: Cow::Borrowed(content),
            sender_pubkey: None,
            sender_sig: None,
            sender_delegation: None,
        }
    }

    /// The content of the request ID example in the interface spec
    fn spec_example() -> EnvelopeContent {
        EnvelopeContent::Call {
            nonce: None,
            ingress_expiry: 1_685_570_400_000_000_000,
            sender: Principal::anonymous(),
            canister_id: Principal::from_slice(b"\x00\x00\x00\x00\x00\x00\x04\xD2"),
            method_name: "hello".to_string(),
            arg: b"DIDL\x00\xFD*".to_vec(),
            sender_info: None,
        }
    }

    const SPEC_EXAMPLE: &str = concat!(
        "d9d9f7a1",                                         // tag 55799, map(1)
        "67636f6e74656e74a6",                               // "content": map(6)
        "6c726571756573745f747970656463616c6c",             // "request_type": "call"
        "6e696e67726573735f6578706972791b1764595927e9c000", // "ingress_expiry"
        "6673656e6465724104",                               // "sender": anonymous
        "6b63616e69737465725f69644800000000000004d2",       // "canister_id"
        "6b6d6574686f645f6e616d656568656c6c6f",             // "method_name": "hello"
        "63617267474449444c00fd2a",                         // "arg"
    );

    /// An Ed25519 public key, DER-encoded as in `sender_pubkey`, with every key byte `fill`
    fn ed25519_der(fill: u8) -> Vec<u8> {
        let mut der = hex::decode("302a300506032b6570032100").unwrap();
        der.extend_from_slice(&[fill; 32]);
        der
    }

    #[test]
    fn envelope_of_spec_example() {
        let content = spec_example();
        // As in the spec
        assert_eq!(
            content.to_request_id().to_string(),
            "1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101"
        );
        assert_envelope_encoded_as(&unsigned(&content), SPEC_EXAMPLE);
    }

    #[test]
    fn envelope_with_every_field() {
        // Principals of the longest (29 bytes) and the shortest (0 bytes) length, a non-ASCII
        // method name, a byte string longer than 255 bytes, and every optional field
        let content = EnvelopeContent::Call {
            nonce: Some(b"nonce-01".to_vec()),
            ingress_expiry: u64::MAX,
            sender: Principal::self_authenticating(ed25519_der(0x11)),
            canister_id: Principal::management_canister(),
            method_name: "grüße_✓".to_string(),
            arg: (0..=255).collect(),
            sender_info: Some(SenderInfo {
                info: b"info".to_vec(),
                signer: Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai")
                    .unwrap()
                    .as_slice()
                    .to_vec(),
                sig: vec![0x5a; 24],
            }),
        };
        let delegation = |pubkey, expiration, targets, permissions, signature| SignedDelegation {
            delegation: Delegation {
                pubkey,
                expiration,
                targets,
                permissions,
            },
            signature,
        };
        let envelope = Envelope {
            content: Cow::Borrowed(&content),
            sender_pubkey: Some(ed25519_der(0x22)),
            sender_sig: Some(vec![0x33; 64]),
            sender_delegation: Some(vec![
                delegation(
                    ed25519_der(0x44),
                    1_700_000_000_000_000_000,
                    Some(vec![
                        Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap(),
                        Principal::management_canister(),
                    ]),
                    Some(DelegationPermissions::Queries),
                    vec![0x55; 64],
                ),
                delegation(
                    ed25519_der(0x66),
                    0,
                    None,
                    Some(DelegationPermissions::All),
                    vec![0x77; 64],
                ),
                delegation(vec![], 23, Some(vec![]), None, vec![]),
            ]),
        };
        let hex = [
            "d9d9f7a4",                                         // tag 55799, map(4)
            "67636f6e74656e74a8",                               // "content": map(8)
            "6c726571756573745f747970656463616c6c",             // "request_type": "call"
            "656e6f6e6365486e6f6e63652d3031",                   // "nonce"
            "6e696e67726573735f6578706972791bffffffffffffffff", // "ingress_expiry"
            // "sender": 29 bytes
            "6673656e646572581d0f11d1806fc5973e48f1b8ebbea37f11fc82be7242a240959af5e5e802",
            "6b63616e69737465725f696440", // "canister_id": management canister
            "6b6d6574686f645f6e616d656b6772c3bcc39f655fe29c93", // "method_name"
            "63617267590100",             // "arg": 256 bytes
            &hex::encode((0..=255).collect::<Vec<u8>>()),
            "6b73656e6465725f696e666fa3", // "sender_info": map(3)
            "64696e666f44696e666f",       // "info"
            "667369676e65724a00000000000000070101", // "signer"
            "637369675818",               // "sig": 24 bytes
            &"5a".repeat(24),
            "6d73656e6465725f7075626b6579582c302a300506032b6570032100", // "sender_pubkey"
            &"22".repeat(32),
            "6a73656e6465725f7369675840", // "sender_sig": 64 bytes
            &"33".repeat(64),
            "7173656e6465725f64656c65676174696f6e83", // "sender_delegation": array(3)
            "a26a64656c65676174696f6ea4",             // map(2), "delegation": map(4)
            "667075626b6579582c302a300506032b6570032100", // "pubkey"
            &"44".repeat(32),
            "6a65787069726174696f6e1b17979cfe362a0000", // "expiration"
            "6774617267657473824a0000000000000002010140", // "targets"
            "6b7065726d697373696f6e736771756572696573", // "permissions": "queries"
            "697369676e61747572655840",                 // "signature": 64 bytes
            &"55".repeat(64),
            "a26a64656c65676174696f6ea3", // map(2), "delegation": map(3)
            "667075626b6579582c302a300506032b6570032100", // "pubkey"
            &"66".repeat(32),
            "6a65787069726174696f6e00",         // "expiration": 0
            "6b7065726d697373696f6e7363616c6c", // "permissions": "all"
            "697369676e61747572655840",         // "signature": 64 bytes
            &"77".repeat(64),
            "a26a64656c65676174696f6ea3", // map(2), "delegation": map(3)
            "667075626b657940",           // "pubkey": empty
            "6a65787069726174696f6e17",   // "expiration": 23
            "677461726765747380",         // "targets": empty
            "697369676e617475726540",     // "signature": empty
        ]
        .concat();
        assert_envelope_encoded_as(&envelope, &hex);
    }

    #[test]
    fn envelope_of_query() {
        let content = EnvelopeContent::Query {
            ingress_expiry: 1_685_570_400_000_000_000,
            sender: Principal::anonymous(),
            canister_id: Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap(),
            method_name: "greet".to_string(),
            arg: b"DIDL\x00\x00".to_vec(),
            nonce: Some(vec![0x99; 32]),
            sender_info: Some(SenderInfo {
                info: vec![],
                signer: vec![],
                sig: vec![],
            }),
        };
        let hex = [
            "d9d9f7a1",                                         // tag 55799, map(1)
            "67636f6e74656e74a8",                               // "content": map(8)
            "6c726571756573745f74797065657175657279",           // "request_type": "query"
            "6e696e67726573735f6578706972791b1764595927e9c000", // "ingress_expiry"
            "6673656e6465724104",                               // "sender": anonymous
            "6b63616e69737465725f69644a00000000000000020101",   // "canister_id"
            "6b6d6574686f645f6e616d6565677265657463617267",     // "method_name": "greet", "arg"
            "464449444c0000",
            "656e6f6e63655820", // "nonce": 32 bytes
            &"99".repeat(32),
            "6b73656e6465725f696e666fa364696e666f40667369676e6572406373696740", // "sender_info"
        ]
        .concat();
        assert_envelope_encoded_as(&unsigned(&content), &hex);
    }

    #[test]
    fn envelope_of_read_state() {
        let content = EnvelopeContent::ReadState {
            ingress_expiry: 1_685_570_400_000_000_000,
            sender: Principal::self_authenticating(ed25519_der(0x11)),
            paths: vec![
                vec![],
                vec![Label::from_bytes(b"")],
                vec!["time".into()],
                vec!["request_status".into(), Label::from_bytes(&[0xab; 32])],
                vec![
                    "canister".into(),
                    Label::from_bytes(
                        Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai")
                            .unwrap()
                            .as_slice(),
                    ),
                    "metadata".into(),
                    "candid:service".into(),
                ],
            ],
        };
        let hex = [
            "d9d9f7a1",                                         // tag 55799, map(1)
            "67636f6e74656e74a4",                               // "content": map(4)
            "6c726571756573745f747970656a726561645f7374617465", // "request_type"
            "6e696e67726573735f6578706972791b1764595927e9c000", // "ingress_expiry"
            // "sender": 29 bytes
            "6673656e646572581d0f11d1806fc5973e48f1b8ebbea37f11fc82be7242a240959af5e5e802",
            "65706174687385",                       // "paths": array(5)
            "80",                                   // []
            "8140",                                 // [""]
            "814474696d65",                         // ["time"]
            "824e726571756573745f7374617475735820", // ["request_status", ..]
            &"ab".repeat(32),
            "844863616e69737465724a00000000000000020101", // ["canister", .., ..]
            "486d657461646174614e63616e6469643a73657276696365",
        ]
        .concat();
        assert_envelope_encoded_as(&unsigned(&content), &hex);
    }

    #[test]
    fn envelope_integers() {
        // Every size of CBOR integer, in `ingress_expiry`
        for (ingress_expiry, int) in [
            (0, "00"),
            (23, "17"),
            (24, "1818"),
            (255, "18ff"),
            (256, "190100"),
            (65_535, "19ffff"),
            (65_536, "1a00010000"),
            (u32::MAX as u64, "1affffffff"),
            (u32::MAX as u64 + 1, "1b0000000100000000"),
            (u64::MAX, "1bffffffffffffffff"),
        ] {
            let content = EnvelopeContent::ReadState {
                ingress_expiry,
                sender: Principal::anonymous(),
                paths: vec![],
            };
            let hex = [
                "d9d9f7a167636f6e74656e74a4",
                "6c726571756573745f747970656a726561645f7374617465",
                "6e696e67726573735f657870697279",
                int,
                "6673656e646572410465706174687380",
            ]
            .concat();
            assert_envelope_encoded_as(&unsigned(&content), &hex);
        }
    }

    #[test]
    fn envelope_string_lengths() {
        // Every size of CBOR length, in `arg` (a byte string) and `method_name` (a text string)
        for (len, bytes_head, text_head) in [
            (0, "40", "60"),
            (23, "57", "77"),
            (24, "5818", "7818"),
            (255, "58ff", "78ff"),
            (256, "590100", "790100"),
            (65_535, "59ffff", "79ffff"),
            (65_536, "5a00010000", "7a00010000"),
        ] {
            let content = EnvelopeContent::Query {
                ingress_expiry: 0,
                sender: Principal::anonymous(),
                canister_id: Principal::management_canister(),
                method_name: "m".repeat(len),
                arg: vec![0xab; len],
                nonce: None,
                sender_info: None,
            };
            let hex = [
                "d9d9f7a167636f6e74656e74a6",
                "6c726571756573745f74797065657175657279",
                "6e696e67726573735f65787069727900",
                "6673656e6465724104",
                "6b63616e69737465725f696440",
                "6b6d6574686f645f6e616d65",
                text_head,
                &"6d".repeat(len),
                "63617267",
                bytes_head,
                &"ab".repeat(len),
            ]
            .concat();
            assert_envelope_encoded_as(&unsigned(&content), &hex);
        }
    }

    #[test]
    fn envelope_decoded_from_other_encodings() {
        // `Envelope::encode_bytes` doesn't write these, but other encoders may
        let content = spec_example();
        for hex in [
            // Without the self-describe tag
            concat!(
                "a167636f6e74656e74a66c726571756573745f747970656463616c6c6e696e67726573735f657870",
                "6972791b1764595927e9c0006673656e64657241046b63616e69737465725f69644800000000000004",
                "d26b6d6574686f645f6e616d656568656c6c6f63617267474449444c00fd2a",
            ),
            // In reverse order, so that `request_type` comes last, with an unknown field
            concat!(
                "d9d9f7a167636f6e74656e74a763617267474449444c00fd2a6b6d6574686f645f6e616d65656865",
                "6c6c6f6b63616e69737465725f69644800000000000004d26673656e64657241046e696e67726573",
                "735f6578706972791b1764595927e9c0006c726571756573745f747970656463616c6c6565787472",
                "6101",
            ),
            // With maps of indefinite length, and text strings and `arg` in chunks
            concat!(
                "d9d9f7bf67636f6e74656e74bf7f68726571756573745f6474797065ff7f626361626c6cff6e696e",
                "67726573735f6578706972791b1764595927e9c0006673656e64657241046b63616e69737465725f",
                "69644800000000000004d26b6d6574686f645f6e616d657f6368656c626c6fff636172675f444449",
                "444c4300fd2affffff",
            ),
        ] {
            assert_envelope_decoded_from(hex, &unsigned(&content));
        }

        // Paths in arrays of indefinite length, a label in chunks, and a 4-byte integer
        let content = EnvelopeContent::ReadState {
            ingress_expiry: 0,
            sender: Principal::anonymous(),
            paths: vec![
                vec![],
                vec!["time".into()],
                vec!["request_status".into(), Label::from_bytes(&[0xab; 32])],
            ],
        };
        let hex = concat!(
            "d9d9f7a167636f6e74656e74a46c726571756573745f747970656a726561645f73746174656e696e",
            "67726573735f6578706972791a000000006673656e64657241046570617468739f9fff9f4474696d",
            "65ff825f48726571756573745f46737461747573ff5820abababababababababababababababababab",
            "ababababababababababababababff",
        );
        assert_envelope_decoded_from(hex, &unsigned(&content));

        // A principal in chunks isn't read. serde buffers the content, since its type is given in
        // a field, and the chunks come out of that buffer as an owned byte buffer, which
        // `Principal` only accepts from Candid.
        let err = from_slice::<Envelope<'_>>(
            &hex::decode(concat!(
                "d9d9f7a167636f6e74656e74a66c726571756573745f747970656463616c6c6e696e67726573735f",
                "6578706972791b1764595927e9c0006673656e6465725f404104ff6b63616e69737465725f696448",
                "00000000000004d26b6d6574686f645f6e616d656568656c6c6f63617267474449444c00fd2a",
            ))
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "Not called by Candid");
    }

    #[test]
    fn responses() {
        assert_encoded_as(
            &QueryResponse::Replied {
                reply: ReplyResponse {
                    arg: b"DIDL\x00\x01\x71\x05hello".to_vec(),
                },
                signatures: vec![NodeSignature {
                    timestamp: 1_697_831_349_698_624_964,
                    signature: vec![0x88; 64],
                    identity: Principal::from_text(
                        "oo4np-rrvnz-5vram-kglex-enhkp-uew6q-vdf6z-whj4x-v44jd-tebaw-nqe",
                    )
                    .unwrap(),
                }],
            },
            &[
                "a366737461747573677265706c696564657265706c79a1636172674d4449444c0001710568656c6c",
                "6f6a7369676e61747572657381a36974696d657374616d701b178fe89df74efdc4697369676e6174",
                "7572655840",
                &"88".repeat(64),
                "686964656e74697479581d356e7b58818a32c97234ea7d096f42a32fb363a797af3891cc81059b02",
            ]
            .concat(),
        );
        assert_encoded_as(
            &QueryResponse::Replied {
                reply: ReplyResponse { arg: vec![] },
                signatures: vec![],
            },
            "a266737461747573677265706c696564657265706c79a16361726740",
        );
        // `reject` is flattened, which makes a map of indefinite length
        assert_encoded_as(
            &QueryResponse::Rejected {
                reject: RejectResponse {
                    reject_code: RejectCode::CanisterReject,
                    reject_message: "nope".to_string(),
                    error_code: Some("IC0406".to_string()),
                },
                signatures: vec![NodeSignature {
                    timestamp: 1,
                    signature: vec![],
                    identity: Principal::anonymous(),
                }],
            },
            concat!(
                "bf667374617475736872656a65637465646b72656a6563745f636f6465046e72656a6563745f6d65",
                "7373616765646e6f70656a6572726f725f636f6465664943303430366a7369676e61747572657381",
                "a36974696d657374616d7001697369676e617475726540686964656e746974794104ff",
            ),
        );
        assert_encoded_as(
            &QueryResponse::Rejected {
                reject: RejectResponse {
                    reject_code: RejectCode::SysFatal,
                    reject_message: String::new(),
                    error_code: None,
                },
                signatures: vec![],
            },
            concat!(
                "bf667374617475736872656a65637465646b72656a6563745f636f6465016e72656a6563745f6d65",
                "7373616765606a6572726f725f636f6465f6ff",
            ),
        );
        // Without `error_code`, as a map of definite length
        assert_decoded_from(
            concat!(
                "a3667374617475736872656a65637465646b72656a6563745f636f6465056e72656a6563745f6d65",
                "73736167656774726170706564",
            ),
            &QueryResponse::Rejected {
                reject: RejectResponse {
                    reject_code: RejectCode::CanisterError,
                    reject_message: "trapped".to_string(),
                    error_code: None,
                },
                signatures: vec![],
            },
        );

        assert_encoded_as(
            &TransportCallResponse::Replied {
                certificate: vec![0xd9, 0xd9, 0xf7, 0xa0],
            },
            "a266737461747573677265706c6965646b636572746966696361746544d9d9f7a0",
        );
        assert_encoded_as(
            &TransportCallResponse::NonReplicatedRejection(RejectResponse {
                reject_code: RejectCode::SysTransient,
                reject_message: "busy".to_string(),
                error_code: Some("IC0515".to_string()),
            }),
            concat!(
                "a46673746174757378186e6f6e5f7265706c6963617465645f72656a656374696f6e6b72656a6563",
                "745f636f6465026e72656a6563745f6d65737361676564627573796a6572726f725f636f64656649",
                "4330353135",
            ),
        );
        assert_encoded_as(
            &TransportCallResponse::Accepted,
            "a166737461747573686163636570746564",
        );
        // As the replica sends it, with the self-describe tag
        assert_decoded_from(
            "d9d9f7a166737461747573686163636570746564",
            &TransportCallResponse::Accepted,
        );

        assert_encoded_as(
            &ReadStateResponse {
                certificate: vec![0xd9, 0xd9, 0xf7, 0xa0],
            },
            "a16b636572746966696361746544d9d9f7a0",
        );

        assert_encoded_as(
            &SubnetMetrics {
                num_canisters: 1,
                canister_state_bytes: 0x1234_5678_9abc,
                consumed_cycles_total: 15_000_000_000_000,
                update_transactions_total: 99,
            },
            concat!(
                "a46d6e756d5f63616e697374657273017463616e69737465725f73746174655f62797465731b0000",
                "123456789abc75636f6e73756d65645f6379636c65735f746f74616ca2001b00000da475abf00001",
                "f678197570646174655f7472616e73616374696f6e735f746f74616c1863",
            ),
        );
        assert_encoded_as(
            &SubnetMetrics {
                num_canisters: 0,
                canister_state_bytes: 0,
                consumed_cycles_total: u128::MAX,
                update_transactions_total: u64::MAX,
            },
            concat!(
                "a46d6e756d5f63616e697374657273007463616e69737465725f73746174655f6279746573007563",
                "6f6e73756d65645f6379636c65735f746f74616ca2001bffffffffffffffff011bffffffffffffff",
                "ff78197570646174655f7472616e73616374696f6e735f746f74616c1bffffffffffffffff",
            ),
        );
    }

    #[test]
    fn reject_code_out_of_range() {
        let err = from_slice::<QueryResponse>(
            &hex::decode(concat!(
                "a3667374617475736872656a65637465646b72656a6563745f636f6465066e72656a6563745f6d65",
                "73736167656774726170706564",
            ))
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid value: 6, expected one of: 1, 2, 3, 4, 5"
        );
    }
}
