//! The bounded request body reader.

use core::pin::Pin;
use core::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame};
use persica_server::service::{BODY_READ_TIMEOUT, BodyError, MAX_BODY_BYTES, collect_body};

/// A body that never yields a frame.
///
/// The value is the request body of a peer that sends a complete head and then
/// no data, which is the read that the deadline exists to bound.
struct Stalled;

impl Body for Stalled {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn a_body_inside_the_limit_is_read_in_full() {
    let body = Full::new(Bytes::from_static(b"grant_type=authorization_code"));
    let collected = collect_body(body, BODY_READ_TIMEOUT)
        .await
        .expect("the body is inside the limit");
    assert_eq!(
        collected,
        Bytes::from_static(b"grant_type=authorization_code")
    );
}

#[tokio::test]
async fn a_body_at_the_limit_is_read() {
    let body = Full::new(Bytes::from(vec![b'a'; MAX_BODY_BYTES]));
    let collected = collect_body(body, BODY_READ_TIMEOUT)
        .await
        .expect("the body is at the limit");
    assert_eq!(collected.len(), MAX_BODY_BYTES);
}

#[tokio::test]
async fn a_body_above_the_limit_is_refused() {
    let body = Full::new(Bytes::from(vec![b'a'; MAX_BODY_BYTES + 1]));
    assert_eq!(
        collect_body(body, BODY_READ_TIMEOUT).await,
        Err(BodyError::TooLarge)
    );
}

#[tokio::test]
async fn a_body_much_above_the_limit_is_refused() {
    let body = Full::new(Bytes::from(vec![b'a'; 4 * MAX_BODY_BYTES]));
    assert_eq!(
        collect_body(body, BODY_READ_TIMEOUT).await,
        Err(BodyError::TooLarge)
    );
}

#[tokio::test]
async fn a_body_that_never_arrives_is_refused_at_the_deadline() {
    let deadline = core::time::Duration::from_millis(50);
    let started = tokio::time::Instant::now();
    assert_eq!(
        collect_body(Stalled, deadline).await,
        Err(BodyError::Timeout)
    );
    assert!(
        started.elapsed() >= deadline,
        "the deadline bounded the read rather than ending it early"
    );
}
