use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Subsystem {
    Filesystem,
    Network,
    Ipc,
    Capabilities,
    Namespaces,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Interface {
    pub id: String,
    pub symbol: String,
    pub value: Option<u64>,
    pub subsystem: Subsystem,
    pub minimum_abi: u32,
    pub kind: String,
    pub hooks: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inventory {
    pub schema_version: u32,
    pub linux_revision: String,
    pub linux_release: String,
    pub landlock_abi: u32,
    pub captured_on: String,
    pub upstream: String,
    pub documentation: String,
    pub enforcement_sources: BTreeMap<String, String>,
    pub permission_categories: Vec<(String, u64)>,
    pub interfaces: Vec<Interface>,
}

impl Inventory {
    pub fn bundled() -> Result<Self, String> {
        let value: Self = serde_json::from_str(include_str!("inventory.json"))
            .map_err(|error| format!("invalid bundled Landlock inventory: {error}"))?;
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), String> {
        let hex = |value: &str, length| {
            value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        };
        let mut ids = BTreeSet::new();
        if self.schema_version != 1
            || self.landlock_abi != 12
            || !hex(&self.linux_revision, 40)
            || self.linux_release.is_empty()
            || self.captured_on.len() != 10
            || !self.upstream.starts_with("https://git.kernel.org/")
            || !self.documentation.starts_with("https://docs.kernel.org/")
            || self.enforcement_sources.len() != 5
            || self
                .enforcement_sources
                .values()
                .any(|digest| !hex(digest, 64))
            || self.permission_categories.len() != 2
            || self.interfaces.is_empty()
        {
            return Err("unsupported or incomplete Landlock inventory provenance".into());
        }
        for entry in &self.interfaces {
            if entry.id != entry.symbol.to_ascii_lowercase()
                || !ids.insert(&entry.id)
                || entry.hooks.is_empty()
                || entry.minimum_abi == 0
                || entry.minimum_abi > self.landlock_abi
                || !matches!(
                    entry.kind.as_str(),
                    "access-right"
                        | "scope"
                        | "capability-member"
                        | "namespace-member"
                        | "implicit-restriction"
                )
                || (entry.kind == "implicit-restriction") != entry.value.is_none()
                || entry.hooks.iter().any(|hook| {
                    hook.is_empty()
                        || !hook
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                })
            {
                return Err(format!(
                    "invalid or duplicate Landlock interface {}",
                    entry.id
                ));
            }
        }
        Ok(())
    }

    /// Every implementation hook required by the reviewed ABI inventory.
    /// This is intentionally de-duplicated and ordered so a qualification
    /// receipt cannot hide an unimplemented subsystem behind a filesystem-only
    /// probe list.
    pub fn declared_hooks(&self) -> Vec<&str> {
        self.interfaces
            .iter()
            .flat_map(|interface| interface.hooks.iter().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_inventory_contains_every_reviewed_category_and_member() {
        let inventory = Inventory::bundled().unwrap();
        let counts = inventory
            .interfaces
            .iter()
            .fold(BTreeMap::new(), |mut values, item| {
                *values.entry(item.subsystem).or_insert(0usize) += 1;
                values
            });
        assert_eq!(
            counts,
            BTreeMap::from([
                (Subsystem::Filesystem, 22),
                (Subsystem::Network, 4),
                (Subsystem::Ipc, 4),
                (Subsystem::Capabilities, 41),
                (Subsystem::Namespaces, 8)
            ])
        );
        assert_eq!(inventory.declared_hooks().len(), 33);
        assert!(inventory.declared_hooks().contains(&"file_open"));
        assert!(inventory.declared_hooks().contains(&"capable"));
        assert!(inventory.declared_hooks().contains(&"namespace_install"));
        let capabilities = inventory
            .interfaces
            .iter()
            .filter(|entry| entry.subsystem == Subsystem::Capabilities)
            .map(|entry| entry.value.unwrap())
            .collect::<BTreeSet<_>>();
        assert_eq!(capabilities, (0..=40).collect());
        assert_eq!(
            inventory
                .permission_categories
                .iter()
                .map(|(_, value)| *value)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([1, 2])
        );
    }

    #[test]
    fn duplicate_or_unclassified_interfaces_and_unknown_fields_are_rejected() {
        let mut inventory = Inventory::bundled().unwrap();
        inventory.interfaces.push(inventory.interfaces[0].clone());
        assert!(inventory.validate().is_err());
        let mut inventory = Inventory::bundled().unwrap();
        inventory.interfaces[0].hooks.clear();
        assert!(inventory.validate().is_err());
        let mut document: serde_json::Value =
            serde_json::from_str(include_str!("inventory.json")).unwrap();
        document["future_unreviewed_field"] = true.into();
        assert!(serde_json::from_value::<Inventory>(document).is_err());
    }
}
