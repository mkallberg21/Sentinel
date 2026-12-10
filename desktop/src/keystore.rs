//! Secrets at rest on the desktop: the OS credential store (Windows Credential Manager,
//! macOS Keychain, the Secret Service on Linux). Used for enrollment links (they carry the
//! pairwise secret) and the family code word hash. Only institution ids are kept in a
//! plain file, so the app knows which entries to read at start.

const SERVICE: &str = "Sentinel";

fn entry(name: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, name).map_err(|e| e.to_string())
}

pub fn put(name: &str, value: &str) -> Result<(), String> {
    entry(name)?.set_password(value).map_err(|e| format!("OS key store: {e}"))
}

pub fn get(name: &str) -> Option<String> {
    entry(name).ok()?.get_password().ok()
}

pub fn delete(name: &str) {
    if let Ok(e) = entry(name) {
        let _ = e.delete_credential();
    }
}

fn list_path() -> std::path::PathBuf {
    crate::state_path().with_file_name("enrolled.json")
}

/// Institution ids with a saved enrollment (not secret).
pub fn enrolled_ids() -> Vec<String> {
    std::fs::read_to_string(list_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_ids(ids: &[String]) {
    let p = list_path();
    let _ = std::fs::create_dir_all(p.parent().unwrap());
    let _ = std::fs::write(p, serde_json::to_string(ids).unwrap());
}

/// Keep an enrollment link for restarts. Errors if the OS key store refused it (the
/// enrollment still works until the app closes).
pub fn save_enrollment(id: &str, uri: &str) -> Result<(), String> {
    put(&format!("enroll:{id}"), uri)?;
    let mut ids = enrolled_ids();
    if !ids.iter().any(|i| i == id) {
        ids.push(id.into());
        save_ids(&ids);
    }
    Ok(())
}

pub fn forget_enrollment(id: &str) {
    delete(&format!("enroll:{id}"));
    let ids: Vec<String> = enrolled_ids().into_iter().filter(|i| i != id).collect();
    save_ids(&ids);
}

/// The saved links, for re-enrolling at start.
pub fn saved_enrollments() -> Vec<String> {
    enrolled_ids().iter().filter_map(|id| get(&format!("enroll:{id}"))).collect()
}
