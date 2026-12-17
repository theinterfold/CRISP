// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::{repo::InputSnapshot, rpc, CONFIG};

use alloy::hex::encode_prefixed;
use bytes::Bytes;
use e3_sdk::indexer::models::E3;
use eyre::{bail, Context, Result};
use serde::{Deserialize, Serialize, Serializer};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// An alert about a round too large for the hand-off repeats no more often than this, and the round
/// is not read and built again for as long.
const TOO_LARGE_ALERT_REPEAT: Duration = Duration::from_secs(900);

/// The program server is computing: it answered 429 because its one proof slot is taken.
#[derive(Debug)]
pub struct ProgramServerBusy;

impl std::fmt::Display for ProgramServerBusy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the program server is busy with a computation (429)")
    }
}

impl std::error::Error for ProgramServerBusy {}

#[derive(Serialize)]
struct ComputeRequest {
    e3_id: Option<String>,
    chain_id: u64,
    interfold_address: String,
    #[serde(serialize_with = "serialize_hex")]
    encryption_scheme_id: Vec<u8>,
    #[serde(serialize_with = "serialize_hex")]
    committee_public_key_hash: Vec<u8>,
    #[serde(serialize_with = "serialize_hex")]
    params: Vec<u8>,
    #[serde(serialize_with = "serialize_hex_tuple")]
    ciphertext_inputs: Vec<(Vec<u8>, u64)>,
    /// One commitment per input, in the same order. Lets the Secure Process reject an input whose
    /// published bytes are not the ciphertext that was proven, instead of losing the round.
    #[serde(serialize_with = "serialize_hex_list")]
    input_commitments: Vec<[u8; 32]>,
    /// The slot each input was published to, in the same order.
    #[serde(serialize_with = "serialize_hex_list")]
    input_slots: Vec<[u8; 20]>,
    /// The entry each input names as the one it extends, plus one, in the same order. Zero means it
    /// extends nothing. The Secure Process walks each slot's chain by this.
    input_parents: Vec<u64>,
    callback_url: Option<String>,
}

fn serialize_hex<S: Serializer>(
    bytes: &impl AsRef<[u8]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&encode_prefixed(bytes))
}

fn serialize_hex_list<S: Serializer, T: AsRef<[u8]>>(
    items: &[T],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(items.iter().map(encode_prefixed))
}

fn serialize_hex_tuple<S: Serializer>(
    tuples: &[(Vec<u8>, u64)],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(
        tuples
            .iter()
            .map(|(bytes, index)| (encode_prefixed(bytes), index)),
    )
}

/// The JSON of a compute request, written one input at a time instead of built whole: a round of
/// thousands of secure-size inputs is gigabytes of hex, and the server holds the inputs already.
/// The length is known before the first byte is sent, so the request has a `Content-Length`.
struct EncodedRequest {
    /// The JSON up to the opening bracket of `ciphertext_inputs`.
    head: Bytes,
    /// The JSON from the closing bracket of `ciphertext_inputs`.
    tail: Bytes,
    inputs: Vec<(Vec<u8>, u64)>,
}

/// `["0x<hex>",<index>]`
fn input_element(bytes: &[u8], index: u64) -> String {
    format!("[\"{}\",{index}]", encode_prefixed(bytes))
}

fn input_element_len(bytes: &[u8], index: u64) -> u64 {
    // `["`, `0x`, two characters a byte, `",`, the index and `]`.
    7 + 2 * bytes.len() as u64 + index.to_string().len() as u64
}

impl EncodedRequest {
    fn new(mut request: ComputeRequest) -> Result<Self> {
        let inputs = std::mem::take(&mut request.ciphertext_inputs);
        let json = serde_json::to_string(&request)?;
        // The key is unique: every other value is hex, a number or the URL.
        let marker = "\"ciphertext_inputs\":[]";
        let Some(at) = json.find(marker) else {
            bail!("the compute request has no ciphertext_inputs to split at");
        };
        let split = at + marker.len() - 1;
        Ok(Self {
            head: Bytes::copy_from_slice(&json.as_bytes()[..split]),
            tail: Bytes::copy_from_slice(&json.as_bytes()[split..]),
            inputs,
        })
    }

    /// Bytes of the whole body.
    fn len(&self) -> u64 {
        let elements: u64 = self
            .inputs
            .iter()
            .map(|(bytes, index)| input_element_len(bytes, *index))
            .sum();
        let commas = self.inputs.len().saturating_sub(1) as u64;
        self.head.len() as u64 + elements + commas + self.tail.len() as u64
    }

    /// The body as chunks: the head, each input, the tail.
    fn into_stream(
        self,
    ) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> + Send + 'static {
        enum Next {
            Head,
            Input(usize),
            Done,
        }
        let parts = Arc::new(self);
        futures_util::stream::unfold((parts, Next::Head), |(parts, next)| async move {
            let (chunk, next) = match next {
                Next::Head => (parts.head.clone(), Next::Input(0)),
                Next::Input(at) if at < parts.inputs.len() => {
                    let (bytes, index) = &parts.inputs[at];
                    let mut element = String::new();
                    if at > 0 {
                        element.push(',');
                    }
                    element.push_str(&input_element(bytes, *index));
                    (Bytes::from(element), Next::Input(at + 1))
                }
                Next::Input(_) => (parts.tail.clone(), Next::Done),
                Next::Done => return None,
            };
            Some((Ok(chunk), (parts, next)))
        })
    }
}

/// The error of a compute request the program server did not accept. A 429 is the program server
/// saying its one proof slot is taken: typed, so the caller can tell it from a refusal.
fn rejection(status: reqwest::StatusCode, body: &str) -> eyre::Report {
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return ProgramServerBusy.into();
    }
    eyre::eyre!("program server rejected the compute request ({status}): {body}")
}

fn too_large_rounds() -> std::sync::MutexGuard<'static, HashMap<String, Instant>> {
    static LAST: std::sync::OnceLock<Mutex<HashMap<String, Instant>>> = std::sync::OnceLock::new();
    LAST.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Note that a round's request does not fit; true when that is news (an alert is due).
fn note_too_large(e3_id: &str) -> bool {
    let mut last = too_large_rounds();
    let due = last
        .get(e3_id)
        .is_none_or(|at| at.elapsed() >= TOO_LARGE_ALERT_REPEAT);
    if due {
        last.insert(e3_id.to_owned(), Instant::now());
    }
    due
}

/// Whether the round's request was found too large a moment ago: reading and building the round
/// again would find the same, so the ingest waits for the alert's interval.
pub fn too_large_recently(e3_id: &str) -> bool {
    too_large_rounds()
        .get(e3_id)
        .is_some_and(|at| at.elapsed() < TOO_LARGE_ALERT_REPEAT)
}

#[derive(Deserialize)]
struct ProcessingResponse {
    status: String,
    e3_id: String,
}

/// Ask the program server to compute round `e3_id` from its indexed inputs. The server answers
/// "processing" and posts the result to `/state/add-result`; any other answer is an error.
pub async fn run_compute(e3_id: &str, e3: E3, inputs: InputSnapshot) -> Result<()> {
    let request = ComputeRequest {
        e3_id: Some(e3_id.to_string()),
        chain_id: e3.chain_id,
        interfold_address: e3.interfold_address,
        encryption_scheme_id: e3.encryption_scheme_id,
        committee_public_key_hash: e3.committee_public_key_hash,
        params: e3.e3_params,
        ciphertext_inputs: inputs.ciphertexts,
        input_commitments: inputs.commitments,
        input_slots: inputs.slots,
        input_parents: inputs.parents,
        callback_url: Some(format!(
            "{}/state/add-result",
            CONFIG.interfold_server_url_for_clients()
        )),
    };

    let encoded = EncodedRequest::new(request)?;
    let length = encoded.len();
    if length > CONFIG.program_server_max_request_bytes {
        let message = format!(
            "the compute request of this round is {length} bytes ({} inputs), over PROGRAM_SERVER_MAX_REQUEST_BYTES \
             ({}); raise it together with OPENVM_MAX_REQUEST_BYTES on the program server, or the round cannot be computed",
            encoded.inputs.len(),
            CONFIG.program_server_max_request_bytes
        );
        if note_too_large(e3_id) {
            log::error!("[e3_id={e3_id}] {message}");
            super::alerts::raise(
                super::alerts::Severity::Page,
                "compute_request_too_large",
                Some(e3_id),
                &message,
            );
        }
        bail!("{message}");
    }
    let response = rpc::HTTP
        .post(format!("{}/run_compute", CONFIG.program_server_url))
        .timeout(Duration::from_secs(CONFIG.program_server_timeout_seconds))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::CONTENT_LENGTH, length)
        .body(reqwest::Body::wrap_stream(encoded.into_stream()))
        .send()
        .await
        .context("Error sending run compute request")?;

    // The program server puts the reason for a refusal in the body: a missing field, a params blob
    // over the size limit, an address that is not 20 bytes. Without it a schema mismatch reads as
    // a bare "400 Bad Request".
    let status = response.status();
    if !status.is_success() {
        let body = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            String::new()
        } else {
            response.text().await.unwrap_or_default()
        };
        return Err(rejection(status, &body));
    }

    let response: ProcessingResponse = response
        .json()
        .await
        .context("Error reading the run compute response")?;
    if response.e3_id != e3_id {
        bail!(
            "Computation request returned unexpected E3 ID: expected {e3_id}, got {}",
            response.e3_id
        );
    }
    if response.status != "processing" {
        bail!(
            "Computation request failed with status: {}",
            response.status
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ComputeRequest;
    use serde_json::json;

    /// The Secure Process can only reject an input whose bytes contradict its commitment if the
    /// commitments, slots, and parents reach it as hex strings and integers, one per input, in the
    /// order of the inputs.
    #[test]
    fn compute_request_carries_commitments_in_input_order() {
        let request = ComputeRequest {
            e3_id: Some("7".to_string()),
            chain_id: 31_337,
            interfold_address: "0x1111111111111111111111111111111111111111".to_string(),
            encryption_scheme_id: vec![0x22; 32],
            committee_public_key_hash: vec![0x33; 32],
            params: vec![1, 2, 3],
            ciphertext_inputs: vec![(vec![0xaa], 0), (vec![0xbb], 1)],
            input_commitments: vec![[0x11; 32], [0x22; 32]],
            input_slots: vec![[0x01; 20], [0x02; 20]],
            input_parents: vec![0, 1],
            callback_url: None,
        };

        let json = serde_json::to_value(&request).expect("request should serialize");

        assert_eq!(json["params"], "0x010203");
        assert_eq!(json["ciphertext_inputs"], json!([["0xaa", 0], ["0xbb", 1]]));
        assert_eq!(
            json["input_commitments"],
            json!([
                format!("0x{}", "11".repeat(32)),
                format!("0x{}", "22".repeat(32))
            ])
        );
        assert_eq!(
            json["input_slots"],
            json!([
                format!("0x{}", "01".repeat(20)),
                format!("0x{}", "02".repeat(20))
            ])
        );
        assert_eq!(json["input_parents"], json!([0, 1]));
    }

    fn request_of(inputs: Vec<(Vec<u8>, u64)>) -> ComputeRequest {
        let n = inputs.len();
        ComputeRequest {
            e3_id: Some("7".to_string()),
            chain_id: 1,
            interfold_address: "0x28cF63B459e6218C69EA97ea7D90541cf648c715".to_string(),
            encryption_scheme_id: vec![0x22; 32],
            committee_public_key_hash: vec![0x33; 32],
            params: vec![1; 256],
            ciphertext_inputs: inputs,
            input_commitments: vec![[0x11; 32]; n],
            input_slots: vec![[0x01; 20]; n],
            input_parents: vec![0; n],
            callback_url: Some("http://127.0.0.1:4400/state/add-result".to_string()),
        }
    }

    async fn streamed(request: ComputeRequest) -> (Vec<u8>, u64) {
        use futures_util::StreamExt;
        let encoded = super::EncodedRequest::new(request).unwrap();
        let length = encoded.len();
        let mut body = Vec::new();
        let mut stream = std::pin::pin!(encoded.into_stream());
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        (body, length)
    }

    /// The streamed body is the JSON the program server has always been sent, byte for byte, and
    /// its announced length is its length: the request is written an input at a time, never built
    /// whole, so a round of thousands of inputs does not need a second copy of itself in memory.
    #[tokio::test]
    async fn the_streamed_request_is_the_same_json_and_its_length_is_known() {
        for sizes in [vec![], vec![0], vec![1], vec![5, 70_000, 3], vec![9; 12]] {
            let inputs: Vec<(Vec<u8>, u64)> = sizes
                .iter()
                .enumerate()
                .map(|(index, size)| (vec![0xab; *size], index as u64 * 7))
                .collect();
            let (body, length) = streamed(request_of(inputs.clone())).await;
            assert_eq!(body, serde_json::to_vec(&request_of(inputs)).unwrap());
            assert_eq!(body.len() as u64, length);
        }
    }

    /// What one secure-8192 input costs in the single request, against the 128 MiB that
    /// `program-runner openvm` accepts unless `OPENVM_MAX_REQUEST_BYTES` is raised: this is why the
    /// size is configured, checked before the request is sent, and documented.
    #[tokio::test]
    async fn the_size_of_a_secure_8192_round_is_what_the_documentation_says() {
        const CIPHERTEXT: usize = 368_666;
        let size = |inputs: usize| {
            super::EncodedRequest::new(request_of(
                (0..inputs)
                    .map(|index| (vec![0xab; CIPHERTEXT], index as u64))
                    .collect(),
            ))
            .unwrap()
            .len()
        };
        let per_input = (size(11) - size(1)) / 10;
        assert_eq!(
            per_input, 737_457,
            "the audit measured 737,457 bytes of JSON an input"
        );
        let default_limit = crate::config::default_program_server_max_request_bytes();
        let fits = default_limit / per_input;
        assert_eq!(
            fits, 182,
            "the program server's default holds this many inputs"
        );
        assert!(size(fits as usize + 1) > default_limit);
    }

    /// A 429 is the program server computing, typed so that a resubmission can wait for it; every
    /// other refusal keeps its status and reason.
    #[test]
    fn a_429_is_the_program_server_computing_and_other_refusals_are_not() {
        let busy = super::rejection(reqwest::StatusCode::TOO_MANY_REQUESTS, "");
        assert!(busy.downcast_ref::<super::ProgramServerBusy>().is_some());
        let refused = super::rejection(reqwest::StatusCode::BAD_REQUEST, "params too large");
        assert!(refused.downcast_ref::<super::ProgramServerBusy>().is_none());
        assert!(
            refused.to_string().contains("400") && refused.to_string().contains("params too large")
        );
    }

    /// A round found too large is not read and built again for as long as its alert is quiet; one
    /// that was not found too large is not held back.
    #[test]
    fn an_oversize_round_is_not_read_again_while_its_alert_is_quiet() {
        assert!(!super::too_large_recently("oversize-test-round"));
        assert!(
            super::note_too_large("oversize-test-round"),
            "the first is news"
        );
        assert!(super::too_large_recently("oversize-test-round"));
        assert!(
            !super::note_too_large("oversize-test-round"),
            "the second is not"
        );
        assert!(!super::too_large_recently("another-round"));
    }
}
