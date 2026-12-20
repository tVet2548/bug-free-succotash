//! A nonblocking, in-memory request/reply contract for two fixture tasks.
//! The outstanding limit is shared across queued, received, and replied
//! requests. Neither endpoint represents a host or guest Mach port.

use std::{collections::VecDeque, sync::Arc};

pub(crate) const MAX_OUTSTANDING: usize = 4;
pub(crate) const MAX_MESSAGE_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Task {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Closed,
    Full,
    TooLarge,
    InvalidReply,
}

/// Opaque, single-use authority to enqueue a reply.
///
/// Separate allocation identities bind the authority to its session and
/// request. Retaining a stale token cannot make it alias a later request.
#[derive(Debug)]
pub(crate) struct ReplyToken {
    session: Arc<()>,
    request: Arc<()>,
}

pub(crate) struct Session {
    identity: Arc<()>,
    closed_by: Option<Task>,
    requests: VecDeque<Vec<u8>>,
    received: Vec<Arc<()>>,
    replies: VecDeque<Vec<u8>>,
}

impl Session {
    pub(crate) fn new() -> Self {
        Self {
            identity: Arc::new(()),
            closed_by: None,
            requests: VecDeque::with_capacity(MAX_OUTSTANDING),
            received: Vec::with_capacity(MAX_OUTSTANDING),
            replies: VecDeque::with_capacity(MAX_OUTSTANDING),
        }
    }

    fn ensure_open(&self) -> Result<(), Error> {
        if self.closed_by.is_some() {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn ensure_size(message: &[u8]) -> Result<(), Error> {
        if message.len() > MAX_MESSAGE_BYTES {
            Err(Error::TooLarge)
        } else {
            Ok(())
        }
    }

    pub(crate) fn client_send(&mut self, message: &[u8]) -> Result<(), Error> {
        self.ensure_open()?;
        Self::ensure_size(message)?;
        if self.requests.len() + self.received.len() + self.replies.len() >= MAX_OUTSTANDING {
            return Err(Error::Full);
        }
        self.requests.push_back(message.to_vec());
        Ok(())
    }

    pub(crate) fn server_receive(&mut self) -> Result<Option<(Vec<u8>, ReplyToken)>, Error> {
        self.ensure_open()?;
        let Some(message) = self.requests.pop_front() else {
            return Ok(None);
        };
        let request = Arc::new(());
        self.received.push(Arc::clone(&request));
        Ok(Some((
            message,
            ReplyToken {
                session: Arc::clone(&self.identity),
                request,
            },
        )))
    }

    pub(crate) fn server_reply(&mut self, token: &ReplyToken, message: &[u8]) -> Result<(), Error> {
        self.ensure_open()?;
        Self::ensure_size(message)?;
        if !Arc::ptr_eq(&self.identity, &token.session) {
            return Err(Error::InvalidReply);
        }
        let index = self
            .received
            .iter()
            .position(|request| Arc::ptr_eq(request, &token.request))
            .ok_or(Error::InvalidReply)?;
        self.replies.push_back(message.to_vec());
        self.received.swap_remove(index);
        Ok(())
    }

    pub(crate) fn client_receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.ensure_open()?;
        Ok(self.replies.pop_front())
    }

    /// Closing either endpoint invalidates its peer, discards both queues,
    /// and revokes all issued reply authorities. Closure is irreversible.
    pub(crate) fn close(&mut self, task: Task) {
        if self.closed_by.is_none() {
            self.closed_by = Some(task);
            self.requests.clear();
            self.received.clear();
            self.replies.clear();
        }
    }
}

#[cfg(test)]
mod tests;
