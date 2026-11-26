#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use clap::CommandFactory;

    const INVENTORY: &str = include_str!("../../../scripts/rust-port/value-inventory/surfaces.tsv");

    fn expected(axis: &str) -> BTreeSet<&'static str> {
        INVENTORY
            .lines()
            .skip(1)
            .filter_map(|line| {
                let (row_axis, rest) = line.split_once('\t').unwrap();
                (row_axis == axis).then(|| rest.split_once('\t').unwrap().0)
            })
            .collect()
    }

    fn commands(command: &clap::Command, prefix: &str, found: &mut BTreeSet<String>) {
        for child in command.get_subcommands() {
            for name in std::iter::once(child.get_name()).chain(child.get_all_aliases()) {
                let path = format!("{prefix}{name}");
                assert!(found.insert(path.clone()), "duplicate clap path {path}");
                commands(child, &format!("{path} "), found);
            }
        }
    }

    fn compare(axis: &str, live: BTreeSet<&str>) {
        let inventory = expected(axis);
        let missing: Vec<_> = live.difference(&inventory).collect();
        let stale: Vec<_> = inventory.difference(&live).collect();
        assert!(
            missing.is_empty() && stale.is_empty(),
            "{axis}: missing inventory {missing:?}, stale inventory {stale:?}"
        );
    }

    #[test]
    fn compiled_cli_tree_matches_reviewed_inventory() {
        let mut live = BTreeSet::new();
        commands(&crate::Cli::command(), "", &mut live);
        compare("cli", live.iter().map(String::as_str).collect());
    }

    #[test]
    fn hidden_access_registry_matches_reviewed_inventory() {
        let live: Vec<_> = crate::access_commands::registered_verbs()
            .map(|verb| format!("access {verb}"))
            .collect();
        compare("access", live.iter().map(String::as_str).collect());
    }
}
