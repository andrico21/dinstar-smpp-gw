//! The negotiated-group observer and the PQ-fallback classifier (plan §R9.5,
//! §R9.6).
//!
//! [`ObservedKxGroup`] and [`ObservedActiveKeyExchange`] wrap every offered
//! group and every started key exchange, delegating **all** trait methods
//! (including the provided ones) to the wrapped value, and report each
//! completed key exchange to the [`KxObserver`]. Completion only happens for
//! the group the server selected, so this records the negotiated group even
//! inside reqwest (Metis M12).
//!
//! The method lists are the rustls 0.23.49 `crypto/mod.rs` facts measured in
//! todo 6 (`docs/research/tls-age-spike.md`):
//! `SupportedKxGroup::{start, start_and_complete, ffdhe_group, name, fips,
//! usable_for_version}` and `ActiveKeyExchange::{complete,
//! complete_for_tls_version, hybrid_component, complete_hybrid_component,
//! pub_key, ffdhe_group, group}`.

extern crate alloc;

use alloc::sync::Arc;
use core::{
    error::Error,
    fmt,
    fmt::{Debug, Formatter},
    hash::{Hash, Hasher},
    ptr,
};
use std::{
    io,
    sync::{LazyLock, Mutex, PoisonError},
};

use rustls::{
    NamedGroup, ProtocolVersion, SupportedProtocolVersion,
    crypto::{
        ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
        aws_lc_rs::{default_provider, kx_group},
    },
    ffdhe_groups::FfdheGroup,
};

/// Observes completed key exchanges, per endpoint.
///
/// The metrics layer (plan §R11.4) implements this to increment
/// `dsgw_tls_kx_completed_total{endpoint, group}`; the Telegram client uses
/// the same signal for the PQ-fallback decision (plan §R9.6: "no `complete`
/// was recorded for that attempt").
pub trait KxObserver: Send + Sync {
    /// Records that a key exchange in `group` completed for `endpoint`.
    fn completed(&self, endpoint: &str, group: NamedGroup);
}

/// A [`SupportedKxGroup`] that reports completions to a [`KxObserver`].
///
/// Wraps the aws-lc-rs static group; every trait method delegates to the
/// wrapped group, so the wrapper is behaviourally invisible except for the
/// observer callback.
pub struct ObservedKxGroup {
    /// The wrapped group.
    inner: &'static dyn SupportedKxGroup,
    /// The endpoint label reported to the observer.
    endpoint: &'static str,
    /// The observer.
    observer: Arc<dyn KxObserver>,
    /// The classical component of an ML-KEM hybrid, or `None` for a
    /// classical group (plan §R9.5: the hybrid component must be recorded,
    /// never the hybrid name).
    classical_component: Option<&'static dyn SupportedKxGroup>,
}

impl Debug for ObservedKxGroup {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedKxGroup")
            .field("inner", &self.inner.name())
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl ObservedKxGroup {
    /// Wraps `inner` for `endpoint`, reporting completions to `observer`.
    #[must_use]
    #[inline]
    pub fn new(
        inner: &'static dyn SupportedKxGroup,
        endpoint: &'static str,
        observer: Arc<dyn KxObserver>,
    ) -> Self {
        let classical_component = classical_component(inner.name());
        Self {
            inner,
            endpoint,
            observer,
            classical_component,
        }
    }

    /// The address of the wrapped group, to match a wrapper against its
    /// group without comparing trait objects.
    #[must_use]
    #[inline]
    pub fn inner_ptr(&self) -> *const dyn SupportedKxGroup {
        let inner: *const dyn SupportedKxGroup = self.inner;
        inner
    }
}

#[deny(
    clippy::missing_trait_methods,
    reason = "every method must delegate to the wrapped group"
)]
impl SupportedKxGroup for ObservedKxGroup {
    #[inline]
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        self.inner.start().map(|kx| {
            let observed: Box<dyn ActiveKeyExchange> = Box::new(ObservedActiveKeyExchange {
                inner: kx,
                endpoint: self.endpoint,
                observer: Arc::clone(&self.observer),
                classical_component: self.classical_component,
            });
            observed
        })
    }

    #[inline]
    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        let completed = self.inner.start_and_complete(peer_pub_key)?;
        // A hybrid group completes in two steps; the negotiated group is the
        // classical component (plan §R9.5).
        let group = self
            .classical_component
            .map_or(completed.group, SupportedKxGroup::name);
        self.observer.completed(self.endpoint, group);
        Ok(completed)
    }

    #[inline]
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    #[inline]
    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    #[inline]
    fn fips(&self) -> bool {
        self.inner.fips()
    }

    #[inline]
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

/// An [`ActiveKeyExchange`] that reports its completion to a [`KxObserver`].
struct ObservedActiveKeyExchange {
    /// The wrapped key exchange.
    inner: Box<dyn ActiveKeyExchange>,
    /// The endpoint label reported to the observer.
    endpoint: &'static str,
    /// The observer.
    observer: Arc<dyn KxObserver>,
    /// The classical component of an ML-KEM hybrid, or `None` for a
    /// classical group (plan §R9.5: the hybrid component must be recorded,
    /// never the hybrid name).
    classical_component: Option<&'static dyn SupportedKxGroup>,
}

impl Debug for ObservedActiveKeyExchange {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedActiveKeyExchange")
            .field("group", &self.group())
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

#[deny(
    clippy::missing_trait_methods,
    reason = "every method must delegate to the wrapped key exchange"
)]
impl ActiveKeyExchange for ObservedActiveKeyExchange {
    #[inline]
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let group = self.reported_group();
        let secret = self.inner.complete(peer_pub_key)?;
        self.observer.completed(self.endpoint, group);
        Ok(secret)
    }

    #[inline]
    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, rustls::Error> {
        let group = self.reported_group();
        let secret = self
            .inner
            .complete_for_tls_version(peer_pub_key, tls_version)?;
        self.observer.completed(self.endpoint, group);
        Ok(secret)
    }

    #[inline]
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    #[inline]
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        // The classical component completed; report the component group
        // (plan §R9.5), never the hybrid name.
        let group = self
            .hybrid_component()
            .map_or_else(|| self.group(), |(component, _)| component);
        let secret = self.inner.complete_hybrid_component(peer_pub_key)?;
        self.observer.completed(self.endpoint, group);
        Ok(secret)
    }

    #[inline]
    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    #[inline]
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    #[inline]
    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

impl ObservedActiveKeyExchange {
    /// The group to report to the observer for a completion.
    ///
    /// A hybrid reports its classical component (plan §R9.5: "must record
    /// the **component** group ... never the hybrid name"); a classical
    /// group reports its own name.
    fn reported_group(&self) -> NamedGroup {
        self.classical_component
            .map_or_else(|| self.inner.group(), SupportedKxGroup::name)
    }
}

/// Builds the provider for `endpoint` with every offered group observed.
///
/// The `kx_groups` of the aws-lc-rs default provider are replaced by the
/// [`PqMode`](crate::PqMode) groups, each wrapped in an [`ObservedKxGroup`]
/// for `endpoint`. `CryptoProvider::kx_groups` holds `&'static dyn
/// SupportedKxGroup`, so each wrapper is owned by a process-lifetime
/// [`LazyLock`] keyed on `(endpoint, observer, groups)`: one allocation per
/// distinct triple, and a client config is built once per endpoint, never per
/// handshake. The key is a leaked `Arc` whose address is unique per triple,
/// so two callers passing equal-but-distinct data still get distinct
/// wrappers (each bound to its own observer).
#[must_use]
#[inline]
#[expect(
    clippy::needless_pass_by_value,
    reason = "the observer is an Arc trait object; the by-value form is the API"
)]
pub fn observed_provider(
    endpoint: &'static str,
    observer: Arc<dyn KxObserver>,
    groups: &[&'static dyn SupportedKxGroup],
) -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = observed_groups(endpoint, Arc::clone(&observer), groups);
    provider
}

/// The observed wrappers for `(endpoint, observer, groups)`.
///
/// Built once per distinct triple and cached for the process lifetime.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the observer is an Arc trait object; the by-value form is the API"
)]
fn observed_groups(
    endpoint: &'static str,
    observer: Arc<dyn KxObserver>,
    groups: &[&'static dyn SupportedKxGroup],
) -> Vec<&'static dyn SupportedKxGroup> {
    static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Vec::new()));

    let key = Key {
        endpoint,
        observer: Arc::clone(&observer),
        groups: groups.to_vec(),
    };

    let mut registry = REGISTRY.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, slices)) = registry.iter().find(|(existing, _)| existing == &key) {
        return to_refs(slices);
    }

    let wrappers: Vec<ObservedKxGroup> = groups
        .iter()
        .map(|group| ObservedKxGroup::new(*group, endpoint, Arc::clone(&observer)))
        .collect();
    // Leak the wrappers: the registry entry must outlive the process, and a
    // leaked slice gives `'static` references without `unsafe`.
    let leaked: &'static [ObservedKxGroup] = Box::leak(wrappers.into_boxed_slice());
    let refs = to_refs(&[leaked]);
    registry.push((key, vec![leaked]));
    refs
}

/// The registry entry: the cache key and the leaked wrapper slices.
type Registry = Vec<(Key, Vec<&'static [ObservedKxGroup]>)>;

/// Coerces observed wrappers to `&'static dyn SupportedKxGroup` references.
///
/// The wrappers live in a process-lifetime leaked slice, so the references
/// are `'static`; the unsizing coercion happens at the closure return type.
fn to_refs(slices: &[&'static [ObservedKxGroup]]) -> Vec<&'static dyn SupportedKxGroup> {
    slices
        .iter()
        .flat_map(|slice| slice.iter())
        .map(|wrapper| -> &'static dyn SupportedKxGroup { wrapper })
        .collect()
}

/// The classical component of an ML-KEM hybrid group, or `None` for a
/// classical group (plan §R9.5).
fn classical_component(group: NamedGroup) -> Option<&'static dyn SupportedKxGroup> {
    match group {
        NamedGroup::X25519MLKEM768 => Some(kx_group::X25519),
        NamedGroup::secp256r1MLKEM768 => Some(kx_group::SECP256R1),
        NamedGroup::secp384r1MLKEM1024 => Some(kx_group::SECP384R1),
        NamedGroup::secp256r1
        | NamedGroup::secp384r1
        | NamedGroup::secp521r1
        | NamedGroup::X25519
        | NamedGroup::X448
        | NamedGroup::FFDHE2048
        | NamedGroup::FFDHE3072
        | NamedGroup::FFDHE4096
        | NamedGroup::FFDHE6144
        | NamedGroup::FFDHE8192
        | NamedGroup::MLKEM512
        | NamedGroup::MLKEM768
        | NamedGroup::MLKEM1024
        | NamedGroup::Unknown(_)
        | _ => None,
    }
}

/// The cache key for [`observed_groups`].
///
/// An endpoint label, the observer, and the offered groups.
///
/// Equality compares the endpoint, the observer by `Arc` address, and the
/// group pointers, so two callers with equal-but-distinct data are distinct
/// keys (each gets its own wrappers).
#[derive(Clone)]
struct Key {
    /// The endpoint label.
    endpoint: &'static str,
    /// The observer.
    observer: Arc<dyn KxObserver>,
    /// The offered groups, by pointer.
    groups: Vec<&'static dyn SupportedKxGroup>,
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint
            && Arc::ptr_eq(&self.observer, &other.observer)
            && self.groups.len() == other.groups.len()
            && self
                .groups
                .iter()
                .zip(other.groups.iter())
                .all(|(left, right)| ptr_eq(*left, *right))
    }
}

impl Eq for Key {}

impl Hash for Key {
    fn hash<H>(&self, state: &mut H)
    where
        H: Hasher,
    {
        self.endpoint.hash(state);
        Arc::as_ptr(&self.observer).hash(state);
        for group in &self.groups {
            ptr_hash(*group, state);
        }
    }
}

/// Compares two `&'static dyn SupportedKxGroup` by their data address.
fn ptr_eq(left: &'static dyn SupportedKxGroup, right: &'static dyn SupportedKxGroup) -> bool {
    ptr::eq(left, right)
}

/// Hashes a `&'static dyn SupportedKxGroup` by its data address.
fn ptr_hash<H>(group: &'static dyn SupportedKxGroup, state: &mut H)
where
    H: Hasher,
{
    let ptr: *const dyn SupportedKxGroup = group;
    ptr.hash(state);
}

/// Whether `err` (or any error in its `source()` chain) is a connection
/// reset or an unexpected EOF: the on-path-attacker-reset signature of
/// plan §R9.6 (tdlib/telegram-bot-api#896).
///
/// The descent also steps through [`rustls::Error::Other`]: rustls 0.23.49
/// implements `std::error::Error` for `Error` without forwarding `source()`
/// for that variant, while `OtherError::source()` yields the wrapped error
/// (the `io::Error` of a failed `complete_io`), so the chain is continued
/// via the public `OtherError.0` field.
///
/// An [`io::Error`] around another error is opened with
/// [`io::Error::get_ref`]: its `source()` skips the inner error, and
/// reqwest reports a reset handshake exactly in that shape.
#[must_use]
#[inline]
pub fn is_handshake_reset(err: &(dyn Error + 'static)) -> bool {
    let mut current: Option<&(dyn Error + 'static)> = Some(err);
    while let Some(error) = current {
        if let Some(io_error) = error.downcast_ref::<io::Error>() {
            if matches!(
                io_error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
            ) {
                return true;
            }
            if let Some(inner) = io_error.get_ref() {
                current = Some(inner);
                continue;
            }
        }
        current = match error.downcast_ref::<rustls::Error>() {
            Some(rustls::Error::Other(other)) => Some(other.0.as_ref()),
            _ => error.source(),
        };
    }
    false
}

/// Formats an [`ObservedKxGroup`] as its wrapped group's name.
///
/// [`NamedGroup`] implements only `Debug`, so the name is rendered through
/// it (the `use_debug` lint is satisfied by the `Debug`-only type).
#[expect(
    clippy::use_debug,
    reason = "NamedGroup implements Debug but not Display"
)]
impl fmt::Display for ObservedKxGroup {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.inner.name())
    }
}
