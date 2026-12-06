//! Enforces the size-critical dependency budget of the agent and its shared crates.

fn dependency_names(manifest: &str, crate_name: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut section = String::new();
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = header.trim().to_string();
            assert!(!section.starts_with("target."), "{crate_name} must not add target-specific sections ({section})");
            assert!(
                section != "build-dependencies" && !section.starts_with("build-dependencies."),
                "{crate_name} must not add build-dependencies ({section})"
            );
            if let Some(dep) = section.strip_prefix("dependencies.") {
                let name = dep.split('.').next().unwrap_or(dep).trim().trim_matches(['"', '\'']);
                names.push(name.to_string());
            }
            continue;
        }
        if section == "dependencies"
            && let Some((key, _)) = line.split_once('=')
        {
            let name = key.split('.').next().unwrap_or(key).trim().trim_matches(['"', '\'']);
            names.push(name.to_string());
        }
    }
    names
}

#[test]
fn agent_crates_keep_minimal_dependencies() {
    let checks: [(&str, &str, &[&str]); 3] = [
        ("warren-agent", include_str!("../Cargo.toml"), &["warren-proto", "warren-wgctl", "libc", "x25519-dalek"]),
        ("warren-proto", include_str!("../../proto/Cargo.toml"), &["sha2", "hmac", "subtle"]),
        ("warren-wgctl", include_str!("../../wgctl/Cargo.toml"), &["libc"]),
    ];
    for (crate_name, manifest, allowed) in checks {
        for dep in dependency_names(manifest, crate_name) {
            assert!(
                allowed.contains(&dep.as_str()),
                "{crate_name} is size-critical: unexpected dependency `{dep}` (allowed: {allowed:?})"
            );
        }
    }
}
