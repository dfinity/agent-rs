#![allow(clippy::needless_lifetimes)]
use crate::agent::{ApiBoundaryNode, RejectCode, RejectResponse, RequestStatusResponse};
use crate::{export::Principal, AgentError, RequestId};
use ic_certification::hash_tree::{HashTree, SubtreeLookupResult};
use ic_certification::{certificate::Certificate, hash_tree::Label, LookupResult};
use ic_transport_types::{ReplyResponse, SubnetMetrics};
use rangemap::RangeInclusiveSet;
use std::collections::{HashMap, HashSet};
use std::str::from_utf8;

use super::{subnet::SubnetType, Subnet};

pub(crate) const DER_PREFIX: &[u8; 37] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";
pub(crate) const KEY_LENGTH: usize = 96;

pub fn extract_der(buf: Vec<u8>) -> Result<Vec<u8>, AgentError> {
    let expected_length = DER_PREFIX.len() + KEY_LENGTH;
    if buf.len() != expected_length {
        return Err(AgentError::DerKeyLengthMismatch {
            expected: expected_length,
            actual: buf.len(),
        });
    }

    let prefix = &buf[0..DER_PREFIX.len()];
    if prefix[..] != DER_PREFIX[..] {
        return Err(AgentError::DerPrefixMismatch {
            expected: DER_PREFIX.to_vec(),
            actual: prefix.to_vec(),
        });
    }

    let key = &buf[DER_PREFIX.len()..];
    Ok(key.to_vec())
}

pub(crate) fn lookup_time<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
) -> Result<u64, AgentError> {
    let mut time = lookup_value(&certificate.tree, ["time".as_bytes()])?;
    Ok(leb128::read::unsigned(&mut time)?)
}

pub(crate) fn lookup_canister_info<Storage: AsRef<[u8]>>(
    certificate: Certificate<Storage>,
    canister_id: Principal,
    path: &str,
) -> Result<Vec<u8>, AgentError> {
    let path_canister = [
        "canister".as_bytes(),
        canister_id.as_slice(),
        path.as_bytes(),
    ];
    lookup_value(&certificate.tree, path_canister).map(<[u8]>::to_vec)
}

pub(crate) fn lookup_canister_metadata<Storage: AsRef<[u8]>>(
    certificate: Certificate<Storage>,
    canister_id: Principal,
    path: &str,
) -> Result<Vec<u8>, AgentError> {
    let path_canister = [
        "canister".as_bytes(),
        canister_id.as_slice(),
        "metadata".as_bytes(),
        path.as_bytes(),
    ];

    lookup_value(&certificate.tree, path_canister).map(<[u8]>::to_vec)
}

pub(crate) fn lookup_subnet_metrics<Storage: AsRef<[u8]>>(
    certificate: Certificate<Storage>,
    subnet_id: Principal,
) -> Result<SubnetMetrics, AgentError> {
    let path_stats = [b"subnet", subnet_id.as_slice(), b"metrics"];
    let metrics = lookup_value(&certificate.tree, path_stats)?;
    Ok(serde_cbor_2::from_slice(metrics)?)
}

pub(crate) fn lookup_subnet_canister_ranges<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
    subnet_id: Principal,
) -> Result<Vec<(Principal, Principal)>, AgentError> {
    let path_ranges = [b"subnet", subnet_id.as_slice(), b"canister_ranges"];
    let ranges = lookup_value(&certificate.tree, path_ranges)?;
    Ok(serde_cbor_2::from_slice(ranges)?)
}

pub(crate) fn lookup_request_status<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
    request_id: &RequestId,
) -> Result<RequestStatusResponse, AgentError> {
    use AgentError::*;
    let path_status = [
        "request_status".into(),
        request_id.to_vec().into(),
        "status".into(),
    ];
    match certificate.tree.lookup_path(&path_status) {
        LookupResult::Absent => Ok(RequestStatusResponse::Unknown),
        LookupResult::Unknown => Err(LookupPathUnknown(path_status.to_vec())),
        LookupResult::Found(status) => match from_utf8(status)? {
            "done" => Ok(RequestStatusResponse::Done),
            "processing" => Ok(RequestStatusResponse::Processing),
            "received" => Ok(RequestStatusResponse::Received),
            "rejected" => lookup_rejection(certificate, request_id),
            "replied" => lookup_reply(certificate, request_id),
            other => Err(InvalidRequestStatus(path_status.into(), other.to_string())),
        },
        LookupResult::Error => Err(LookupPathError(path_status.into())),
    }
}

pub(crate) fn lookup_rejection<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
    request_id: &RequestId,
) -> Result<RequestStatusResponse, AgentError> {
    let reject_code = lookup_reject_code(certificate, request_id)?;
    let reject_message = lookup_reject_message(certificate, request_id)?;
    let error_code = lookup_error_code(certificate, request_id)?;

    Ok(RequestStatusResponse::Rejected(RejectResponse {
        reject_code,
        reject_message,
        error_code,
    }))
}

pub(crate) fn lookup_reject_code<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
    request_id: &RequestId,
) -> Result<RejectCode, AgentError> {
    let path = [
        "request_status".as_bytes(),
        request_id.as_slice(),
        "reject_code".as_bytes(),
    ];
    let code = lookup_value(&certificate.tree, path)?;
    let mut readable = code;
    let code_digit = leb128::read::unsigned(&mut readable)?;
    Ok(RejectCode::try_from(code_digit)?)
}

pub(crate) fn lookup_reject_message<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
    request_id: &RequestId,
) -> Result<String, AgentError> {
    let path = [
        "request_status".as_bytes(),
        request_id.as_slice(),
        "reject_message".as_bytes(),
    ];
    let msg = lookup_value(&certificate.tree, path)?;
    Ok(from_utf8(msg)?.to_string())
}

pub(crate) fn lookup_error_code<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
    request_id: &RequestId,
) -> Result<Option<String>, AgentError> {
    let path = [
        "request_status".as_bytes(),
        request_id.as_slice(),
        "error_code".as_bytes(),
    ];
    let msg = lookup_value(&certificate.tree, path);
    match msg {
        Ok(val) => Ok(Some(from_utf8(val)?.to_string())),
        Err(AgentError::LookupPathAbsent(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn lookup_reply<Storage: AsRef<[u8]>>(
    certificate: &Certificate<Storage>,
    request_id: &RequestId,
) -> Result<RequestStatusResponse, AgentError> {
    let path = [
        "request_status".as_bytes(),
        request_id.as_slice(),
        "reply".as_bytes(),
    ];
    let reply_data = lookup_value(&certificate.tree, path)?;
    let arg = Vec::from(reply_data);
    Ok(RequestStatusResponse::Replied(ReplyResponse { arg }))
}

/// The cert should contain both /subnet/<subnet_id> and /canister_ranges/<subnet_id>
pub(crate) fn lookup_subnet_and_ranges<Storage: AsRef<[u8]> + Clone>(
    subnet_id: &Principal,
    certificate: &Certificate<Storage>,
) -> Result<Subnet, AgentError> {
    let mut subnet = lookup_incomplete_subnet(subnet_id, certificate)?;
    let canister_ranges = lookup_canister_ranges(subnet_id, certificate)?;
    subnet.canister_ranges = canister_ranges;
    Ok(subnet)
}

/// This function will *not* populate `canister_ranges`. See [`lookup_canister_ranges`] or [`lookup_subnet_and_ranges`] for that.
pub(crate) fn lookup_incomplete_subnet<Storage: AsRef<[u8]> + Clone>(
    subnet_id: &Principal,
    certificate: &Certificate<Storage>,
) -> Result<Subnet, AgentError> {
    let subnet_tree = lookup_tree(&certificate.tree, [b"subnet", subnet_id.as_slice()])?;
    let key = lookup_value(&subnet_tree, [b"public_key".as_ref()])?.to_vec();
    let node_keys_subtree = lookup_tree(&subnet_tree, [b"node".as_ref()])?;
    let mut node_keys = HashMap::new();
    for path in node_keys_subtree.list_paths() {
        if path.len() < 2 {
            // if it's absent, it's because this is the wrong subnet
            return Err(AgentError::CertificateNotAuthorized());
        }
        if path[1].as_bytes() != b"public_key" {
            continue;
        }
        if path.len() > 2 {
            return Err(AgentError::LookupPathError(
                path.into_iter()
                    .map(|label| label.as_bytes().to_vec().into())
                    .collect(),
            ));
        }
        let node_id = Principal::try_from_slice(path[0].as_bytes())?;
        let node_key = lookup_value(&node_keys_subtree, [node_id.as_slice(), b"public_key"])?;
        node_keys.insert(node_id, node_key.to_vec());
    }
    let subnet_type = match lookup_value(&subnet_tree, [b"type".as_ref()]) {
        Ok(value) => Some(match from_utf8(value)? {
            "system" => SubnetType::System,
            "application" => SubnetType::Application,
            "verified_application" => SubnetType::VerifiedApplication,
            "cloud_engine" => SubnetType::CloudEngine,
            other => SubnetType::Unknown(other.to_string()),
        }),
        Err(AgentError::LookupPathAbsent(_)) => None,
        Err(e) => return Err(e),
    };
    let subnet = Subnet {
        id: *subnet_id,
        canister_ranges: RangeInclusiveSet::new_with_step_fns(),
        key,
        node_keys,
        subnet_type,
    };
    Ok(subnet)
}

pub(crate) fn lookup_canister_ranges<Storage: AsRef<[u8]> + Clone>(
    subnet_id: &Principal,
    certificate: &Certificate<Storage>,
) -> Result<RangeInclusiveSet<Principal>, AgentError> {
    match certificate
        .tree
        .lookup_path([b"subnet", subnet_id.as_slice(), b"canister_ranges"])
    {
        LookupResult::Found(_) => {
            let ranges: Vec<(Principal, Principal)> =
                lookup_subnet_canister_ranges(certificate, *subnet_id)?;
            let mut canister_ranges = RangeInclusiveSet::new();
            for (low, high) in ranges {
                canister_ranges.insert(low..=high);
            }
            Ok(canister_ranges)
        }
        _ => {
            let canister_ranges_tree = lookup_tree(
                &certificate.tree,
                [b"canister_ranges", subnet_id.as_slice()],
            )?;
            let mut canister_ranges = RangeInclusiveSet::new_with_step_fns();
            for shard in canister_ranges_tree.list_paths() {
                // /canister_ranges/<subnet_id>/<shard>
                let [shard] = shard.as_slice() else {
                    return Err(AgentError::CertificateVerificationFailed());
                };
                let shard_ranges: Vec<(Principal, Principal)> =
                    serde_cbor_2::from_slice::<Vec<(Principal, Principal)>>(lookup_value(
                        &canister_ranges_tree,
                        [shard.as_bytes()],
                    )?)?;
                for (low, high) in shard_ranges {
                    canister_ranges.insert(low..=high);
                }
            }

            Ok(canister_ranges)
        }
    }
}

pub(crate) fn lookup_api_boundary_nodes<Storage: AsRef<[u8]> + Clone>(
    certificate: Certificate<Storage>,
) -> Result<Vec<ApiBoundaryNode>, AgentError> {
    // API boundary nodes paths in the state tree, as defined in the spec (https://internetcomputer.org/docs/current/references/ic-interface-spec#state-tree-api-bn).
    let api_bn_path = "api_boundary_nodes".as_bytes();
    let domain_path = "domain".as_bytes();
    let ipv4_path = "ipv4_address".as_bytes();
    let ipv6_path = "ipv6_address".as_bytes();

    let api_bn_tree = lookup_tree(&certificate.tree, [api_bn_path])?;

    let mut api_bns = Vec::<ApiBoundaryNode>::new();
    let paths = api_bn_tree.list_paths();
    let node_ids = paths
        .iter()
        .map(|path| {
            path.first()
                .map(Label::as_bytes)
                .ok_or_else(AgentError::CertificateVerificationFailed)
        })
        .collect::<Result<HashSet<&[u8]>, _>>()?;

    for node_id in node_ids {
        let domain =
            String::from_utf8(lookup_value(&api_bn_tree, [node_id, domain_path])?.to_vec())
                .map_err(|err| AgentError::Utf8ReadError(err.utf8_error()))?;

        let ipv6_address =
            String::from_utf8(lookup_value(&api_bn_tree, [node_id, ipv6_path])?.to_vec())
                .map_err(|err| AgentError::Utf8ReadError(err.utf8_error()))?;

        let ipv4_address = match lookup_value(&api_bn_tree, [node_id, ipv4_path]) {
            Ok(ipv4) => Some(
                String::from_utf8(ipv4.to_vec())
                    .map_err(|err| AgentError::Utf8ReadError(err.utf8_error()))?,
            ),
            // By convention an absent path `/api_boundary_nodes/<node_id>/ipv4_address` in the state tree signifies that ipv4 is None.
            Err(AgentError::LookupPathAbsent(_)) => None,
            Err(err) => return Err(err),
        };

        let api_bn = ApiBoundaryNode {
            domain,
            ipv6_address,
            ipv4_address,
        };

        api_bns.push(api_bn);
    }

    Ok(api_bns)
}

/// The path to [`lookup_value`]
pub trait LookupPath {
    type Item: AsRef<[u8]>;
    type Iter<'a>: Iterator<Item = &'a Self::Item>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_>;
    fn into_vec(self) -> Vec<Label<Vec<u8>>>;
}

impl<'b, const N: usize> LookupPath for [&'b [u8]; N] {
    type Item = &'b [u8];
    type Iter<'a>
        = std::slice::Iter<'a, &'b [u8]>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        self.as_slice().iter()
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.map(Label::from_bytes).into()
    }
}
impl<'b, 'c> LookupPath for &'c [&'b [u8]] {
    type Item = &'b [u8];
    type Iter<'a>
        = std::slice::Iter<'a, &'b [u8]>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        <[_]>::iter(self)
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.iter().map(|v| Label::from_bytes(v)).collect()
    }
}
impl<'b> LookupPath for Vec<&'b [u8]> {
    type Item = &'b [u8];
    type Iter<'a>
        = std::slice::Iter<'a, &'b [u8]>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        <[_]>::iter(self.as_slice())
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.into_iter().map(Label::from_bytes).collect()
    }
}

impl<const N: usize> LookupPath for [Vec<u8>; N] {
    type Item = Vec<u8>;
    type Iter<'a>
        = std::slice::Iter<'a, Vec<u8>>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        self.as_slice().iter()
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.map(Label::from).into()
    }
}
impl<'c> LookupPath for &'c [Vec<u8>] {
    type Item = Vec<u8>;
    type Iter<'a>
        = std::slice::Iter<'a, Vec<u8>>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        <[_]>::iter(self)
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.iter().map(|v| Label::from(v.clone())).collect()
    }
}
impl LookupPath for Vec<Vec<u8>> {
    type Item = Vec<u8>;
    type Iter<'a>
        = std::slice::Iter<'a, Vec<u8>>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        <[_]>::iter(self.as_slice())
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.into_iter().map(Label::from).collect()
    }
}

impl<Storage: AsRef<[u8]> + Into<Vec<u8>>, const N: usize> LookupPath for [Label<Storage>; N] {
    type Item = Label<Storage>;
    type Iter<'a>
        = std::slice::Iter<'a, Label<Storage>>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        self.as_slice().iter()
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.map(Label::from_label).into()
    }
}
impl<'c, Storage: AsRef<[u8]> + Into<Vec<u8>>> LookupPath for &'c [Label<Storage>] {
    type Item = Label<Storage>;
    type Iter<'a>
        = std::slice::Iter<'a, Label<Storage>>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        <[_]>::iter(self)
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self.iter()
            .map(|v| Label::from_bytes(v.as_bytes()))
            .collect()
    }
}
impl LookupPath for Vec<Label<Vec<u8>>> {
    type Item = Label<Vec<u8>>;
    type Iter<'a>
        = std::slice::Iter<'a, Label<Vec<u8>>>
    where
        Self: 'a;
    fn iter(&self) -> Self::Iter<'_> {
        <[_]>::iter(self.as_slice())
    }
    fn into_vec(self) -> Vec<Label<Vec<u8>>> {
        self
    }
}

/// Looks up a value in the certificate's tree at the specified hash.
///
/// Returns the value if it was found; otherwise, errors with `LookupPathAbsent`, `LookupPathUnknown`, or `LookupPathError`.
pub fn lookup_value<P: LookupPath, Storage: AsRef<[u8]>>(
    tree: &HashTree<Storage>,
    path: P,
) -> Result<&[u8], AgentError> {
    use AgentError::*;
    match tree.lookup_path(path.iter()) {
        LookupResult::Absent => Err(LookupPathAbsent(path.into_vec())),
        LookupResult::Unknown => Err(LookupPathUnknown(path.into_vec())),
        LookupResult::Found(value) => Ok(value),
        LookupResult::Error => Err(LookupPathError(path.into_vec())),
    }
}

/// Looks up a subtree in the certificate's tree at the specified hash.
///
/// Returns the value if it was found; otherwise, errors with `LookupPathAbsent` or `LookupPathUnknown`.
pub fn lookup_tree<P: LookupPath, Storage: AsRef<[u8]> + Clone>(
    tree: &HashTree<Storage>,
    path: P,
) -> Result<HashTree<Storage>, AgentError> {
    use AgentError::*;
    match tree.lookup_subtree(path.iter()) {
        SubtreeLookupResult::Absent => Err(LookupPathAbsent(path.into_vec())),
        SubtreeLookupResult::Unknown => Err(LookupPathUnknown(path.into_vec())),
        SubtreeLookupResult::Found(value) => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_certification::hash_tree::{fork, label, leaf};
    #[cfg(all(target_family = "wasm", feature = "wasm-bindgen"))]
    use wasm_bindgen_test::wasm_bindgen_test;

    // The lookups below run on certificates whose signature has already been verified, but a
    // malicious subnet can still sign a malformed tree. They must reject it rather than panic.

    fn cert(tree: HashTree<Vec<u8>>) -> Certificate<Vec<u8>> {
        Certificate {
            tree,
            signature: vec![],
            delegation: None,
        }
    }

    fn subnet_id() -> Principal {
        Principal::from_text("uzr34-akd3s-xrdag-3ql62-ocgoh-ld2ao-tamcv-54e7j-krwgb-2gm4z-oqe")
            .unwrap()
    }

    #[cfg_attr(not(target_family = "wasm"), test)]
    #[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
    fn oversized_node_id_is_rejected() {
        let subnet_id = subnet_id();
        let node = label(
            vec![0xff; 30],
            label(b"public_key".to_vec(), leaf(b"key".to_vec())),
        );
        let subnet = fork(
            label(b"node".to_vec(), node),
            label(b"public_key".to_vec(), leaf(b"key".to_vec())),
        );
        let tree = label(
            b"subnet".to_vec(),
            label(subnet_id.as_slice().to_vec(), subnet),
        );
        assert!(matches!(
            lookup_incomplete_subnet(&subnet_id, &cert(tree)),
            Err(AgentError::PrincipalError(_))
        ));
    }

    #[cfg_attr(not(target_family = "wasm"), test)]
    #[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
    fn leaf_canister_ranges_is_rejected() {
        let subnet_id = subnet_id();
        let tree = label(
            b"canister_ranges".to_vec(),
            label(subnet_id.as_slice().to_vec(), leaf(vec![])),
        );
        assert!(matches!(
            lookup_canister_ranges(&subnet_id, &cert(tree)),
            Err(AgentError::CertificateVerificationFailed())
        ));
    }

    #[cfg_attr(not(target_family = "wasm"), test)]
    #[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
    fn leaf_api_boundary_nodes_is_rejected() {
        let tree = label(b"api_boundary_nodes".to_vec(), leaf(vec![]));
        assert!(matches!(
            lookup_api_boundary_nodes(cert(tree)),
            Err(AgentError::CertificateVerificationFailed())
        ));
    }

    // The leaves below hold CBOR. The tests pin how it is read, and what is reported for CBOR
    // that can't be read, to what serde_cbor 0.11.2 does.

    fn cbor_leaf(hex: &str) -> HashTree<Vec<u8>> {
        leaf(hex::decode(hex).unwrap())
    }

    fn subnet_leaf(name: &[u8], hex: &str) -> HashTree<Vec<u8>> {
        let subnet = label(name.to_vec(), cbor_leaf(hex));
        label(
            b"subnet".to_vec(),
            label(subnet_id().as_slice().to_vec(), subnet),
        )
    }

    #[cfg_attr(not(target_family = "wasm"), test)]
    #[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
    fn subnet_metrics_leaf() {
        let metrics =
            |hex: &str| lookup_subnet_metrics(cert(subnet_leaf(b"metrics", hex)), subnet_id());
        // `consumed_cycles_total` maps 0 to its low and 1 to its high 64 bits, which may be
        // left out or null
        for (cycles, total) in [
            ("a10005", 5),
            ("a2000501f6", 5),
            ("a200050101", (1 << 64) + 5),
        ] {
            let metrics = metrics(&[
                "d9d9f7a46d6e756d5f63616e697374657273027463616e69737465725f73746174655f6279746573",
                "1903e875636f6e73756d65645f6379636c65735f746f74616c",
                cycles,
                "78197570646174655f7472616e73616374696f6e735f746f74616c03",
            ]
            .concat())
            .unwrap();
            assert_eq!(metrics.num_canisters, 2);
            assert_eq!(metrics.canister_state_bytes, 1000);
            assert_eq!(metrics.consumed_cycles_total, total);
            assert_eq!(metrics.update_transactions_total, 3);
        }

        let err = metrics("a0").unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid CBOR data, could not deserialize: missing field `num_canisters`"
        );
        assert_eq!(
            format!("{err:?}"),
            "InvalidCborData(ErrorImpl { code: Message(\"missing field `num_canisters`\"), offset: 0 })"
        );
    }

    #[cfg_attr(not(target_family = "wasm"), test)]
    #[cfg_attr(target_family = "wasm", wasm_bindgen_test)]
    fn canister_ranges_leaves() {
        let subnet_id = subnet_id();
        let principal = |hex| Principal::from_slice(&hex::decode(hex).unwrap());
        let expected = vec![
            principal("00000000000000000101")..=principal("00000000000000070101"),
            principal("00000000021000000101")..=principal("00000000021fffff0101"),
        ];

        // In /subnet/<subnet_id>/canister_ranges
        let tree = subnet_leaf(
            b"canister_ranges",
            concat!(
                "82824a000000000000000001014a00000000000000070101",
                "824a000000000210000001014a00000000021fffff0101",
            ),
        );
        let ranges = lookup_canister_ranges(&subnet_id, &cert(tree)).unwrap();
        assert_eq!(ranges.iter().cloned().collect::<Vec<_>>(), expected);

        // In shards under /canister_ranges/<subnet_id>
        let shards = fork(
            label(
                hex::decode("00000000000000000101").unwrap(),
                cbor_leaf("81824a000000000000000001014a00000000000000070101"),
            ),
            label(
                hex::decode("00000000021000000101").unwrap(),
                cbor_leaf("81824a000000000210000001014a00000000021fffff0101"),
            ),
        );
        let tree = label(
            b"canister_ranges".to_vec(),
            label(subnet_id.as_slice().to_vec(), shards),
        );
        let ranges = lookup_canister_ranges(&subnet_id, &cert(tree)).unwrap();
        assert_eq!(ranges.iter().cloned().collect::<Vec<_>>(), expected);

        // A range that isn't a pair
        let tree = subnet_leaf(b"canister_ranges", "81814a00000000000000000101");
        let err = lookup_canister_ranges(&subnet_id, &cert(tree)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid CBOR data, could not deserialize: invalid length 1, expected a tuple of size 2"
        );
    }
}
