//! Architecture guard (todo 33): the first-party dependency edges of every
//! crate manifest must lie inside the plan table (plan §R1).
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;
    use std::{fs, path::Path};

    use toml::{Table, Value};

    type BoxError = Box<dyn Error>;

    /// Every first-party crate of the workspace.
    const ALL_CRATES: [&str; 12] = [
        "dinstar-smpp-gw",
        "dsgw-core",
        "dsgw-harden",
        "dsgw-observe",
        "dsgw-smpp",
        "dsgw-smpp-codec",
        "dsgw-sms",
        "dsgw-store",
        "dsgw-telegram",
        "dsgw-testkit",
        "dsgw-tls",
        "xtask",
    ];

    /// The plan table (plan §R1): a crate and the first-party crates it may
    /// depend on through a `path` edge in `[dependencies]` or
    /// `[build-dependencies]`.
    const PLAN: [(&str, &[&str]); 12] = [
        ("dsgw-smpp-codec", &[]),
        ("dsgw-sms", &[]),
        ("dsgw-tls", &[]),
        ("dsgw-harden", &[]),
        ("dsgw-observe", &["dsgw-tls", "dsgw-smpp-codec"]),
        ("dsgw-store", &["dsgw-sms", "dsgw-smpp-codec"]),
        ("dsgw-telegram", &["dsgw-tls", "dsgw-observe"]),
        (
            "dsgw-smpp",
            &["dsgw-smpp-codec", "dsgw-tls", "dsgw-observe"],
        ),
        (
            "dsgw-core",
            &[
                "dsgw-smpp-codec",
                "dsgw-sms",
                "dsgw-tls",
                "dsgw-harden",
                "dsgw-observe",
                "dsgw-store",
                "dsgw-telegram",
                "dsgw-smpp",
            ],
        ),
        ("dsgw-testkit", &["dsgw-smpp-codec"]),
        ("xtask", &[]),
        (
            "dinstar-smpp-gw",
            &[
                "dsgw-core",
                "dsgw-harden",
                "dsgw-observe",
                "dsgw-sms",
                "dsgw-smpp",
                "dsgw-smpp-codec",
                "dsgw-store",
                "dsgw-telegram",
                "dsgw-tls",
            ],
        ),
    ];

    /// The edges a manifest carries that the plan table does not list.
    ///
    /// not in plan section R1.
    const NOT_IN_PLAN: &[(&str, &str)] = &[];

    /// The first-party `path` edges of one dependency section: the keys
    /// that name a first-party crate and carry a `path`.
    fn path_edges(section: &Table) -> Vec<String> {
        section
            .iter()
            .filter(|(key, value)| {
                ALL_CRATES.contains(&key.as_str())
                    && value
                        .as_table()
                        .is_some_and(|table| table.get("path").is_some())
            })
            .map(|(key, _value)| key.clone())
            .collect()
    }

    /// The first-party `path` edges of one manifest: `[dependencies]` and
    /// `[build-dependencies]`.
    fn manifest_edges(doc: &Table) -> Vec<String> {
        let mut out = Vec::new();
        for section in ["dependencies", "build-dependencies"] {
            if let Some(Value::Table(table)) = doc.get(section) {
                out.extend(path_edges(table));
            }
        }
        out
    }

    /// The plan entry of `name`: the first-party crates it may depend on.
    fn plan_entry(name: &str) -> Option<&'static [&'static str]> {
        PLAN.iter()
            .find(|(crate_name, _edges)| *crate_name == name)
            .map(|(_crate_name, edges)| *edges)
    }

    /// Pins that every first-party `path` edge of every crate manifest lies
    /// inside the plan table and that every crate is in the table.
    #[test]
    fn architecture_guard() -> Result<(), BoxError> {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let crates_dir = root.join("crates");
        let mut unexpected: Vec<(String, String)> = Vec::new();
        let mut missing_crate: Vec<String> = Vec::new();
        for dir_entry in fs::read_dir(crates_dir)? {
            let entry = dir_entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let manifest = path.join("Cargo.toml");
            let text = fs::read_to_string(&manifest)?;
            let doc: Table = toml::from_str(&text)?;
            let edges = manifest_edges(&doc);
            match plan_entry(&name) {
                None => missing_crate.push(name),
                Some(allowed) => {
                    for edge in edges {
                        if !allowed.contains(&edge.as_str()) {
                            unexpected.push((name.clone(), edge));
                        }
                    }
                }
            }
        }
        unexpected.sort();
        missing_crate.sort();
        assert!(
            missing_crate.is_empty(),
            "crates not in the plan table: {missing_crate:?}"
        );
        let unexpected_refs: Vec<(&str, &str)> = unexpected
            .iter()
            .map(|(crate_name, edge)| (crate_name.as_str(), edge.as_str()))
            .collect();
        assert_eq!(
            unexpected_refs, NOT_IN_PLAN,
            "the edges not in the plan table (plan §R1): {unexpected_refs:?}"
        );
        Ok(())
    }
}
