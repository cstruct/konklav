//! Where control-plane handlers get their database connection: from the
//! pool, or, for an operation in a batch, the batch's own connection, so
//! that every operation of the batch runs in its one transaction.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::Extensions;
use axum::http::request::Parts;
use diesel_async::pooled_connection::deadpool::Object;
use diesel_async::{AsyncConnection, TransactionManager};
use konklav_store::{Connection, Pool};
use tokio::sync::{Mutex, OwnedMappedMutexGuard, OwnedMutexGuard};

use crate::AppState;
use crate::error::ApiError;

/// The connection a batch runs its operations on, put in each operation's
/// request extensions.
#[derive(Clone)]
pub(crate) struct Shared(pub(crate) Arc<Mutex<Object<Connection>>>);

/// A connection a control-plane write runs on, checked out and put in a
/// transaction the first time a handler asks, so the audit layer can write
/// the change's record in the same transaction and commit both
/// (`crate::audit`).
#[derive(Clone)]
pub(crate) struct Pending(pub(crate) Arc<Mutex<Option<Object<Connection>>>>);

impl Pending {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }
}

/// A handler's source of database connections. Checking one out is
/// deferred to [`Db::get`], so a handler can validate and hash before it
/// holds a connection.
pub(crate) struct Db {
    pool: Pool,
    shared: Option<Shared>,
    pending: Option<Pending>,
}

impl Db {
    pub(crate) fn new(state: &AppState, extensions: &Extensions) -> Self {
        Self {
            pool: state.pool.clone(),
            shared: extensions.get::<Shared>().cloned(),
            pending: extensions.get::<Pending>().cloned(),
        }
    }

    /// A pooled connection, the batch's, or the write's.
    pub(crate) async fn get(&self) -> Result<Conn, ApiError> {
        if let Some(Shared(conn)) = &self.shared {
            return Ok(Conn::Shared(conn.clone().lock_owned().await));
        }
        let Some(Pending(slot)) = &self.pending else {
            return Ok(Conn::Pooled(self.pool.get().await?));
        };
        let mut slot = slot.clone().lock_owned().await;
        if slot.is_none() {
            let mut conn = self.pool.get().await?;
            <Connection as AsyncConnection>::TransactionManager::begin_transaction(&mut *conn)
                .await?;
            *slot = Some(conn);
        }
        OwnedMutexGuard::try_map(slot, Option::as_mut)
            .map(Conn::Pending)
            .map_err(|_| ApiError::internal("the write's connection went missing"))
    }
}

impl<S> FromRequestParts<S> for Db
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Self::new(&AppState::from_ref(state), &parts.extensions)))
    }
}

/// A connection from [`Db::get`].
// Boxing the pooled one would cost an allocation per request to save a
// few hundred bytes of stack.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Conn {
    Pooled(Object<Connection>),
    Shared(OwnedMutexGuard<Object<Connection>>),
    Pending(OwnedMappedMutexGuard<Option<Object<Connection>>, Object<Connection>>),
}

impl Deref for Conn {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        match self {
            Self::Pooled(conn) => conn,
            Self::Shared(conn) => conn,
            Self::Pending(conn) => conn,
        }
    }
}

impl DerefMut for Conn {
    fn deref_mut(&mut self) -> &mut Connection {
        match self {
            Self::Pooled(conn) => conn,
            Self::Shared(conn) => conn,
            Self::Pending(conn) => conn,
        }
    }
}
