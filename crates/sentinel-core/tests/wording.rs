//! Wording rules for everything Sentinel publishes (docs, README, store listings, app text):
//! Sentinel is a member-side app, so it is never called "agentless" except to say it is not.

use std::path::Path;

fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if p.is_dir() {
            if !["target", "node_modules", "build", ".git", ".gradle", "third_party"].contains(&name.as_str()) {
                files(&p, out);
            }
        } else if ["md", "txt", "kt", "swift", "js", "html", "json", "xml", "rs"]
            .iter()
            .any(|x| name.ends_with(&format!(".{x}")))
        {
            out.push(p);
        }
    }
}

#[test]
fn sentinel_is_never_called_agentless() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut all = vec![];
    for d in ["docs", "android/app/src/main", "apple", "desktop/ui", "desktop/src", "browser-extension", "crates"] {
        files(&root.join(d), &mut all);
    }
    all.push(root.join("README.md"));
    let mut bad = vec![];
    for f in all {
        if f.ends_with("wording.rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        for (n, line) in text.lines().enumerate() {
            let l = line.to_lowercase();
            if l.contains("agentless")
                && !(l.contains("not \"agentless\"")
                    || l.contains("not agentless")
                    || l.contains("never described as agentless")
                    || l.contains("never called agentless"))
            {
                bad.push(format!("{}:{}: {}", f.display(), n + 1, line.trim()));
            }
        }
    }
    assert!(bad.is_empty(), "Sentinel is a member-side app, never agentless:\n{}", bad.join("\n"));
}
