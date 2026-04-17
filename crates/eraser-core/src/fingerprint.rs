use crate::finding::Finding;
use sha2::{Digest, Sha256};

pub fn finding_fingerprint(f: &Finding) -> String {
    let raw = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        f.commit_sha, f.path, f.pack_id, f.rule_id, f.byte_start, f.byte_end, f.blob_oid
    );
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}
