use crate::{
    error::ApiError,
    model::{ReplyInfo, StoredRequest},
};
use bytes::Bytes;
use quantum_share_core::types::SecretMetadata;
use std::future::Future;

pub type Result<T> = std::result::Result<T, ApiError>;

/// Rate-limited actions, each with its own budget per client address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateBucket {
    /// Creating secrets and requests, and replying to requests.
    Create,
    /// Sending email.
    Email,
}

impl RateBucket {
    pub fn name(self) -> &'static str {
        match self {
            RateBucket::Create => "create",
            RateBucket::Email => "email",
        }
    }
}

#[derive(Debug, Clone)]
pub struct OutboundRequest {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct OutboundResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct RequestRecord {
    pub stored: StoredRequest,
    /// Set once someone has replied.
    pub reply: Option<ReplyInfo>,
}

#[derive(Debug)]
pub enum PutReply {
    /// Stored. Carries the requester's notification address, which the backend has now deleted.
    Stored {
        notify_email: Option<String>,
    },
    AlreadyFulfilled,
    NotFound,
}

#[derive(Debug)]
pub enum TakeReply {
    /// The stored reply body. The request and its reply are deleted.
    Reply(Bytes),
    Pending,
    NotFound,
}

/// Storage and platform services behind the HTTP API.
///
/// Bodies are the exact JSON the API returns, so a backend never parses or rewrites ciphertext.
/// Every method must only ever see ciphertext, ids, public keys and request tokens.
pub trait Backend: Clone + Send + Sync + 'static {
    /// Unix time in seconds.
    fn now(&self) -> i64;

    fn healthy(&self) -> impl Future<Output = bool> + Send;

    /// Stores a new secret until `meta.expires_at`. Fails if the id exists.
    fn put_secret(
        &self,
        meta: &SecretMetadata,
        body: Bytes,
    ) -> impl Future<Output = Result<()>> + Send;

    fn secret_metadata(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<Option<SecretMetadata>>> + Send;

    /// Returns the stored body. A one-time secret must be deleted in the same atomic step,
    /// so two concurrent opens can never both succeed.
    fn open_secret(&self, id: &str) -> impl Future<Output = Result<Option<Bytes>>> + Send;

    /// Records one email sent for a secret. Returns false, without recording, once `limit` is reached.
    fn count_secret_email(&self, id: &str, limit: u32)
        -> impl Future<Output = Result<bool>> + Send;

    /// Stores a new request until its expiry. Fails if the id exists.
    fn put_request(
        &self,
        stored: &StoredRequest,
        notify_email: Option<String>,
    ) -> impl Future<Output = Result<()>> + Send;

    fn get_request(&self, id: &str) -> impl Future<Output = Result<Option<RequestRecord>>> + Send;

    /// Stores the only reply a request accepts.
    fn put_reply(
        &self,
        id: &str,
        info: ReplyInfo,
        body: Bytes,
    ) -> impl Future<Output = Result<PutReply>> + Send;

    /// Hands over the reply and deletes the request, atomically.
    fn take_reply(&self, id: &str) -> impl Future<Output = Result<TakeReply>> + Send;

    fn delete_request(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Returns false when `key` has used up its budget for `bucket`.
    fn rate_limit(
        &self,
        bucket: RateBucket,
        key: &str,
    ) -> impl Future<Output = Result<bool>> + Send;

    /// POSTs to an external HTTPS service (Resend, Turnstile).
    fn http_post(
        &self,
        request: OutboundRequest,
    ) -> impl Future<Output = Result<OutboundResponse>> + Send;

    /// Stores a Slack request flow state. Fails if the request_id exists.
    fn put_slack_request_flow(
        &self,
        flow: &quantum_share_core::types::SlackRequestFlow,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Gets a Slack request flow by request_id.
    fn get_slack_request_flow(
        &self,
        request_id: &str,
    ) -> impl Future<Output = Result<Option<quantum_share_core::types::SlackRequestFlow>>> + Send;

    /// Updates a Slack request flow's state. Atomic compare-and-swap on state field.
    fn update_slack_request_flow_state(
        &self,
        request_id: &str,
        expected_state: quantum_share_core::types::SlackRequestState,
        new_state: quantum_share_core::types::SlackRequestState,
        dm_channel: Option<String>,
        dm_ts: Option<String>,
    ) -> impl Future<Output = Result<bool>> + Send;

    /// Mark a Slack request flow as nudged (atomic check-and-set).
    /// Returns true if the flow was marked (wasn't already marked), false if already marked or not found.
    fn mark_slack_request_flow_nudged(
        &self,
        request_id: &str,
    ) -> impl Future<Output = Result<bool>> + Send;

    /// Finds Slack request flows that need nudges (nudge_due_at <= now, !nudged, state matches).
    fn find_slack_flows_needing_nudge(
        &self,
        now: i64,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<quantum_share_core::types::SlackRequestFlow>>> + Send;

    /// Consumes a request flow token (atomic check-and-set, returns true if consumed, false if already used).
    fn consume_request_flow_token(
        &self,
        token_nonce: &str,
        ttl_seconds: i64,
    ) -> impl Future<Output = Result<bool>> + Send;
}
