// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Requester-provided census.
//!
//! When a round declares `CensusMode::ByRequester`, the requester contract names its electorate in
//! one of two ways. The server drops zero addresses and duplicates from either.
//!
//! - `getCensusCommitment(uint256 e3Id) returns (uint256 root, string cid)`: the census root, and
//!   the IPFS document `{"addresses": ["0x…", …]}` it was built from. The caller must check the
//!   addresses against the root, because the gateway that serves the document is not trusted.
//! - `getCensus(uint256 e3Id) returns (address[])`: the addresses themselves, from the chain.
//!
//! A requester without the first method, or with an empty CID, is asked for the second.
//!
//! There is no fallback. A round that declared `ByRequester` and cannot be answered is an error,
//! not a round that quietly becomes a token vote with the wrong electorate.

use crate::server::rpc;
use alloy::primitives::{Address, U256};
use alloy::sol;
use eyre::{ensure, Context, Result};
use serde::Deserialize;
use std::collections::HashSet;

/// Largest census the server accepts: the capacity of the depth-20 eligibility tree. The depth is
/// fixed in the Noir circuit and mirrored by `MERKLE_TREE_MAX_DEPTH` in `@crisp-e3/sdk`; a larger
/// electorate produces proofs the circuit cannot check.
///
/// It is also the trust boundary on requester input: dedup, hashing and tree construction are all
/// linear in the census length.
pub(super) const MAX_CENSUS_SIZE: usize = 1 << 20;

sol! {
    #[sol(rpc)]
    contract ICensusProvider {
        function getCensus(uint256 e3Id) external view returns (address[]);
        function getCensusCommitment(uint256 e3Id) external view returns (uint256 root, string cid);
    }
}

/// Largest census document the server reads: `MAX_CENSUS_SIZE` addresses of 46 bytes each, with
/// room for whitespace.
const MAX_DOCUMENT_BYTES: usize = 64 << 20;

/// The electorate a requester named.
#[derive(Debug, PartialEq, Eq)]
pub struct RequesterCensus {
    pub addresses: Vec<Address>,
    /// The root the requester committed to. The addresses came from outside the chain, so they
    /// count only if they rebuild it. `None` when the chain itself served the addresses.
    pub committed_root: Option<U256>,
}

#[derive(Deserialize)]
struct CensusDocument {
    addresses: Vec<Address>,
}

/// Reads the eligible voter set from the E3 requester.
///
/// Returns `None` when the E3 id is invalid, the requester answers neither method, the IPFS
/// document cannot be read, the census exceeds [`MAX_CENSUS_SIZE`], or nothing usable remains. Under
/// `ByRequester` the caller turns that into a hard error.
pub async fn try_fetch_requester_census(
    requester: Address,
    e3_id: &str,
    rpc_url: &str,
    ipfs_gateway: &str,
) -> Option<RequesterCensus> {
    match fetch_census(requester, e3_id, rpc_url, ipfs_gateway).await {
        Ok(census) => {
            log::info!(
                "[e3_id={e3_id}] Using requester-provided census from {requester}: {} eligible addresses",
                census.addresses.len()
            );
            Some(census)
        }
        Err(error) => {
            log::warn!("[e3_id={e3_id}] Requester {requester} provided no census: {error:#}");
            None
        }
    }
}

async fn fetch_census(
    requester: Address,
    e3_id: &str,
    rpc_url: &str,
    ipfs_gateway: &str,
) -> Result<RequesterCensus> {
    let e3_id = U256::from_str_radix(e3_id, 10).wrap_err("invalid E3 id")?;
    let contract = ICensusProvider::new(requester, rpc::http_provider(rpc_url)?);

    // Only an answer without a commitment allows `getCensus`. A requester may have both, and the
    // root the round gets is final, so a failed read must not choose between them.
    let commitment = match contract.getCensusCommitment(e3_id).call().await {
        Ok(commitment) => Some(commitment),
        Err(error) if is_contract_answer(&error) => None,
        Err(error) => return Err(error).wrap_err("getCensusCommitment could not be read"),
    };
    if let Some(commitment) = commitment.filter(|commitment| !commitment.cid.is_empty()) {
        let addresses = read_census_document(ipfs_gateway, &commitment.cid)
            .await
            .wrap_err_with(|| format!("the census document {} is unreadable", commitment.cid))?;
        return Ok(RequesterCensus {
            addresses: usable_census(addresses)?,
            committed_root: Some(commitment.root),
        });
    }

    // Read at head: the E3's `requestBlock` is an EIP-6372 timestamp, so there is no block height
    // to pin to. Head and snapshot agree because `getCensus(e3Id)` MUST be immutable once the round
    // is open; otherwise ballots cast against one eligibility tree would be checked against another.
    let census = contract
        .getCensus(e3_id)
        .call()
        .await
        .wrap_err("getCensus did not answer")?;

    Ok(RequesterCensus {
        addresses: usable_census(census)?,
        committed_root: None,
    })
}

/// Whether a failed call is the contract's own answer (a revert, or data of another shape), not a
/// node that could not be asked.
fn is_contract_answer(error: &alloy::contract::Error) -> bool {
    match error {
        alloy::contract::Error::TransportError(error) => {
            error.as_error_resp().is_some_and(|payload| {
                payload.as_revert_data().is_some()
                    || payload.message.to_lowercase().contains("revert")
            })
        }
        _ => true,
    }
}

/// Reads the addresses of an IPFS census document through `gateway`, a URL that ends where the CID
/// goes.
async fn read_census_document(gateway: &str, cid: &str) -> Result<Vec<Address>> {
    // Any contract can name a CID, and it goes into a URL.
    ensure!(
        cid.len() <= 128 && cid.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "not a CID"
    );
    let mut response = rpc::HTTP
        .get(format!("{gateway}{cid}"))
        .send()
        .await
        .and_then(|response| response.error_for_status())
        // The error text carries the URL, which may hold a gateway key.
        .map_err(reqwest::Error::without_url)?;
    let mut document = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            document.len() + chunk.len() <= MAX_DOCUMENT_BYTES,
            "the document exceeds {MAX_DOCUMENT_BYTES} bytes"
        );
        document.extend_from_slice(&chunk);
    }
    let document: CensusDocument =
        serde_json::from_slice(&document).wrap_err("not a census document")?;
    Ok(document.addresses)
}

fn usable_census(census: Vec<Address>) -> Result<Vec<Address>> {
    // Checked before dedup and hashing, which are what scale with the array.
    ensure!(
        census.len() <= MAX_CENSUS_SIZE,
        "{} census addresses exceed the {MAX_CENSUS_SIZE} the eligibility tree can hold",
        census.len()
    );
    sanitize_census(census).ok_or_else(|| eyre::eyre!("no usable census addresses"))
}

/// Drops zero addresses and duplicates, keeping first-seen order so the leaf order is
/// deterministic. A duplicate would get two leaves and so two ballots. `None` when nothing is left.
fn sanitize_census(census: Vec<Address>) -> Option<Vec<Address>> {
    let mut seen = HashSet::new();
    let deduped: Vec<Address> = census
        .into_iter()
        .filter(|address| !address.is_zero() && seen.insert(*address))
        .collect();

    (!deduped.is_empty()).then_some(deduped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 20])
    }

    #[test]
    fn dedupes_in_first_seen_order_and_drops_zero_addresses() {
        let census = vec![addr(3), addr(1), Address::ZERO, addr(3), addr(2), addr(1)];
        assert_eq!(
            sanitize_census(census),
            Some(vec![addr(3), addr(1), addr(2)])
        );
    }

    #[test]
    fn a_census_with_no_usable_address_is_rejected() {
        assert_eq!(sanitize_census(vec![]), None);
        assert_eq!(sanitize_census(vec![Address::ZERO, Address::ZERO]), None);
    }

    /// A gateway that serves `body` for `/ipfs/bafycensus` and 404 for anything else.
    fn gateway(body: String) -> String {
        let server = actix_web::HttpServer::new(move || {
            let body = body.clone();
            actix_web::App::new().route(
                "/ipfs/bafycensus",
                actix_web::web::get().to(move || {
                    let body = body.clone();
                    async move { body }
                }),
            )
        })
        .workers(1)
        .bind("127.0.0.1:0")
        .unwrap();
        let address = server.addrs()[0];
        actix_web::rt::spawn(server.run());
        format!("http://{address}/ipfs/")
    }

    #[actix_web::test]
    async fn reads_the_addresses_of_a_census_document() {
        let gateway = gateway(format!(
            r#"{{"schema":"x","addresses":["{}","{}"]}}"#,
            addr(2),
            addr(1)
        ));
        assert_eq!(
            read_census_document(&gateway, "bafycensus").await.unwrap(),
            vec![addr(2), addr(1)]
        );
        assert!(read_census_document(&gateway, "bafymissing").await.is_err());
    }

    /// A node whose requester answers `getCensus` with one address, and `getCensusCommitment` with
    /// `commitment_error`.
    fn node(commitment_error: serde_json::Value) -> String {
        let server = actix_web::HttpServer::new(move || {
            let commitment_error = commitment_error.clone();
            actix_web::App::new().default_service(actix_web::web::to(
                move |request: actix_web::web::Json<serde_json::Value>| {
                    let commitment_error = commitment_error.clone();
                    async move {
                        use alloy::sol_types::{SolCall, SolValue};
                        let selector =
                            alloy::hex::encode(ICensusProvider::getCensusCommitmentCall::SELECTOR);
                        let mut answer = serde_json::json!({"jsonrpc": "2.0", "id": request["id"]});
                        if request["params"].to_string().contains(&selector) {
                            answer["error"] = commitment_error;
                        } else {
                            let census = vec![addr(1)].abi_encode();
                            answer["result"] = alloy::hex::encode_prefixed(census).into();
                        }
                        actix_web::web::Json(answer)
                    }
                },
            ))
        })
        .workers(1)
        .bind("127.0.0.1:0")
        .unwrap();
        let address = server.addrs()[0];
        actix_web::rt::spawn(server.run());
        format!("http://{address}/")
    }

    #[actix_web::test]
    async fn asks_for_the_addresses_only_when_the_requester_has_no_commitment() {
        let reverted = node(serde_json::json!({"code": 3, "message": "execution reverted"}));
        let census = fetch_census(addr(9), "1", &reverted, "http://unused/")
            .await
            .unwrap();
        assert_eq!(census.addresses, vec![addr(1)]);
        assert_eq!(census.committed_root, None);

        let failing = node(serde_json::json!({"code": -32603, "message": "internal error"}));
        assert!(fetch_census(addr(9), "1", &failing, "http://unused/")
            .await
            .is_err());
    }

    #[actix_web::test]
    async fn refuses_a_document_with_a_bad_address_and_a_cid_that_is_a_path() {
        let gateway = gateway(r#"{"addresses":["0x12"]}"#.to_owned());
        assert!(read_census_document(&gateway, "bafycensus").await.is_err());
        for cid in ["../admin", "bafycensus?x=1", "a/b"] {
            let error = read_census_document(&gateway, cid).await.unwrap_err();
            assert!(error.to_string().contains("not a CID"), "{error}");
        }
    }
}
