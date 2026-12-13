//! Which control-plane areas an operator may use.

use std::collections::BTreeSet;

/// Covers every other capability.
pub const CONTROL_ALL: &str = "konklav:control:all";

/// The control-plane capabilities the console's areas need.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    Subjects,
    /// Erasing subjects, apart from managing them because it can't be
    /// undone.
    Erase,
    Tenants,
    Authz,
    Sessions,
    Keys,
    Invites,
    Clients,
    /// Recording relying systems' scopes.
    Scopes,
    /// Reading the audit log.
    Audit,
}

impl Capability {
    pub const ALL: [Self; 10] = [
        Self::Subjects,
        Self::Erase,
        Self::Tenants,
        Self::Authz,
        Self::Sessions,
        Self::Invites,
        Self::Clients,
        Self::Keys,
        Self::Scopes,
        Self::Audit,
    ];

    /// The `konklav:` action that grants it.
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::Subjects => "konklav:subjects:manage",
            Self::Erase => "konklav:subjects:erase",
            Self::Tenants => "konklav:tenants:manage",
            Self::Authz => "konklav:authz:manage",
            Self::Sessions => "konklav:sessions:manage",
            Self::Keys => "konklav:keys:manage",
            Self::Invites => "konklav:invites:manage",
            Self::Clients => "konklav:clients:manage",
            Self::Scopes => "konklav:scopes:register",
            Self::Audit => "konklav:audit:read",
        }
    }

    /// What it lets an operator do, for the console's overview.
    #[must_use]
    pub const fn describes(self) -> &'static str {
        match self {
            Self::Subjects => "Subjects, their credentials and personal data reports",
            Self::Erase => "Erasing subjects",
            Self::Tenants => "Tenants, memberships and access requests",
            Self::Authz => "Catalog, templates, roles, assignments, shares and entitlements",
            Self::Sessions => "Listing and revoking sessions",
            Self::Keys => "Signing keys",
            Self::Invites => "Inviting people by email or link",
            Self::Clients => "OIDC clients",
            Self::Scopes => "Registered scopes",
            Self::Audit => "Reading the audit log",
        }
    }
}

/// The capabilities an operator holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants {
    /// Signed in with the bootstrap token, which the control plane accepts
    /// for everything.
    bootstrap: bool,
    held: BTreeSet<String>,
}

impl Grants {
    #[must_use]
    pub fn bootstrap() -> Self {
        Self {
            bootstrap: true,
            held: BTreeSet::new(),
        }
    }

    /// From the capabilities `GET /v1/capabilities` lists.
    #[must_use]
    pub fn held(actions: impl IntoIterator<Item = String>) -> Self {
        Self {
            bootstrap: false,
            held: actions.into_iter().collect(),
        }
    }

    /// Whether the control plane would let the operator use `capability`'s
    /// area, as its guard decides: the capability itself or `control:all`.
    // r[impl item.console.capability-gating]
    #[must_use]
    pub fn allows(&self, capability: Capability) -> bool {
        self.bootstrap || self.held.contains(CONTROL_ALL) || self.held.contains(capability.action())
    }

    /// The capabilities held, as listed, for display.
    pub fn listed(&self) -> impl Iterator<Item = &str> {
        self.held.iter().map(String::as_str)
    }

    /// Whether the operator holds any control-plane capability, which is
    /// what a batch needs; each of its operations still needs its own.
    #[must_use]
    pub fn any(&self) -> bool {
        self.bootstrap || !self.held.is_empty()
    }

    #[must_use]
    pub fn is_bootstrap(&self) -> bool {
        self.bootstrap
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // r[verify item.console.capability-gating]
    #[test]
    fn areas_need_their_capability_or_control_all() {
        let people = Grants::held(["konklav:subjects:manage".to_owned()]);
        assert!(people.allows(Capability::Subjects));
        assert!(!people.allows(Capability::Sessions));
        assert!(
            !people.allows(Capability::Erase),
            "managing subjects doesn't let an operator erase them"
        );

        let root = Grants::held([CONTROL_ALL.to_owned()]);
        assert!(Capability::ALL.iter().all(|c| root.allows(*c)));

        assert!(
            Capability::ALL
                .iter()
                .all(|c| Grants::bootstrap().allows(*c))
        );
        assert!(
            Capability::ALL
                .iter()
                .all(|c| !Grants::default().allows(*c))
        );
    }

    #[test]
    fn unrelated_actions_grant_nothing() {
        let grants = Grants::held(["konklav:import".to_owned(), "project:read".to_owned()]);
        assert!(Capability::ALL.iter().all(|c| !grants.allows(*c)));
    }
}
