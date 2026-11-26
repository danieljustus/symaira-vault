//! Dedicated, encrypted Git pairing lane. No vault index, working-tree file,
//! hooks that stage a vault commit, or ordinary branch history enters this push.

use super::{GIT_COMMAND_TIMEOUT, GitError, is_commit_id, run_process_with_timeout_and_input};
use sha2::{Digest, Sha256};
use std::{
    io::{Seek, Write},
    path::Path,
    process::{Output, Stdio},
};
use symvault_crypto::{SecretBytes, decrypt_scrypt, encrypt_scrypt};

const ARTIFACT: &str = "artifact.age";
const MAX_ARTIFACT: usize = 64 * 1024;
const DELIVERY_ERROR: &str = "could not verify Git pairing response delivery; keep this vault and check origin before retrying with a new invitation";

#[derive(Clone, Copy)]
pub enum ArtifactKind {
    Invitation,
    Response,
}

impl ArtifactKind {
    fn name(self) -> &'static str {
        match self {
            Self::Invitation => "invite",
            Self::Response => "response",
        }
    }

    fn delivery_error(self) -> &'static str {
        match self {
            Self::Invitation => "could not verify Git pairing invitation delivery; check origin",
            Self::Response => DELIVERY_ERROR,
        }
    }
}

pub struct ReceivedArtifact {
    pub bytes: Vec<u8>,
    reference: String,
    commit: String,
}

pub struct PairingRemote<'a> {
    root: &'a Path,
    token: &'a str,
}

impl<'a> PairingRemote<'a> {
    /// The operator's configured origin, if any. Git pairing needs one fetch
    /// and push URL for the same repository so the acceptor can read it back.
    pub fn configured(root: &'a Path, token: &'a str) -> Result<Option<Self>, String> {
        if !root.join(".git").exists() {
            return Ok(None);
        }
        let remote = Self { root, token };
        let fetch = git(Some(root), &["remote", "get-url", "--all", "origin"], None)
            .map_err(|_| "could not resolve Git pairing origin")?;
        if fetch.status.code() == Some(2) {
            return Ok(None);
        }
        if !fetch.status.success() {
            return Err("could not resolve Git pairing origin".into());
        }
        let fetch = std::str::from_utf8(&fetch.stdout)
            .map_err(|_| "invalid Git pairing origin")?
            .trim_end_matches(['\r', '\n']);
        let push = remote.command(&["remote", "get-url", "--push", "--all", "origin"], None)?;
        let push = std::str::from_utf8(&push).map_err(|_| "invalid Git pairing origin")?;
        if fetch.is_empty()
            || fetch.contains(['\r', '\n'])
            || fetch != push.trim_end_matches(['\r', '\n'])
        {
            return Err("Git pairing requires one origin with matching fetch and push URLs".into());
        }
        check_url(fetch, token)?;
        Ok(Some(remote))
    }

    /// Obtain the normal vault branch, without checking out inherited files.
    /// Pairing artifacts are fetched separately into the object database.
    pub fn clone_for_join(root: &'a Path, url: &str, token: &'a str) -> Result<Self, String> {
        check_url(url, token)?;
        let path = root.to_str().ok_or("vault path must be UTF-8")?;
        let output = git(
            None,
            &[
                "clone",
                "--no-checkout",
                "--no-tags",
                "--single-branch",
                "--no-local",
                "--",
                url,
                path,
            ],
            None,
        )
        .map_err(|error| match error {
            GitError::GitNotFound => {
                "clone vault: git is required but was not found in PATH; install git and retry"
            }
            _ => "clone vault: could not reach Git pairing remote",
        })?;
        if !output.status.success() {
            return Err("clone vault: could not reach Git pairing remote".into());
        }
        Self::configured(root, token)?.ok_or_else(|| "clone vault: no Git pairing origin".into())
    }

    /// Check out only after authenticating the invitation. Legacy tracked
    /// pairing state and executable filesystem indirections are not imported.
    pub fn checkout_for_join(&self) -> Result<(), String> {
        let tree = self.command(&["ls-tree", "-rz", "HEAD"], None)?;
        for record in tree.split(|byte| *byte == 0).filter(|row| !row.is_empty()) {
            let line = std::str::from_utf8(record).map_err(|_| "invalid vault Git tree")?;
            let (descriptor, path) = line.split_once('\t').ok_or("invalid vault Git tree")?;
            let blob = descriptor
                .strip_prefix("100644 blob ")
                .or_else(|| descriptor.strip_prefix("100755 blob "))
                .filter(|oid| is_commit_id(oid))
                .ok_or("clone vault: remote contains unsafe Git objects")?;
            let secret_config =
                if super::gitpolicy::deny_class(path) == Some(super::DenyClass::Config) {
                    let bytes = self.command(&["cat-file", "blob", blob], None)?;
                    super::gitpolicy::secret_bearing_config_keys(&bytes)
                        .map_or(true, |keys| !keys.is_empty())
                } else {
                    false
                };
            if path.contains(self.token)
                || super::gitpolicy::deny_class_any_component(path)
                    == Some(super::DenyClass::SymvaultState)
                || super::gitpolicy::refuses_incoming_change(path, secret_config)
            {
                return Err(
                    "clone vault: remote contains unsafe or legacy tracked pairing paths".into(),
                );
            }
        }
        // `clone --no-checkout` left an empty index in a new directory.
        self.command(&["read-tree", "-m", "-u", "HEAD"], None)?;
        Ok(())
    }

    /// Push a one-file, parentless commit to a create-only ref, then require
    /// an independent remote readback of that exact commit. Never forward Git
    /// output: it can contain arbitrary remote-controlled text.
    pub fn publish(&self, kind: ArtifactKind, bytes: &[u8]) -> Result<(), String> {
        self.publish_inner(kind, bytes)
            .map_err(|_| kind.delivery_error().into())
    }

    fn publish_inner(&self, kind: ArtifactKind, bytes: &[u8]) -> Result<(), String> {
        let passphrase = SecretBytes::new(self.token.as_bytes());
        let sealed = encrypt_scrypt(bytes, &passphrase, 14)
            .map_err(|_| "could not seal pairing artifact")?;
        if sealed.len() > MAX_ARTIFACT {
            return Err("pairing artifact is too large".into());
        }
        let blob = self.object_id(&["hash-object", "-w", "--stdin"], Some(&sealed))?;
        let input = format!("100644 blob {blob}\t{ARTIFACT}\n");
        let tree = self.object_id(&["mktree"], Some(input.as_bytes()))?;
        let commit = self.object_id(
            &[
                "-c",
                "user.name=Symaira Vault",
                "-c",
                "user.email=pairing@symvault.invalid",
                "commit-tree",
                &tree,
                "--no-gpg-sign",
                "-m",
                "Symaira Vault pairing artifact",
            ],
            None,
        )?;
        let reference = self.reference(kind);
        let lease = format!("--force-with-lease={reference}:");
        let refspec = format!("{commit}:{reference}");
        self.command(
            &[
                "push",
                "--no-follow-tags",
                "--recurse-submodules=no",
                &lease,
                "--",
                "origin",
                &refspec,
            ],
            None,
        )?;
        if self.remote_commit(&reference)?.as_deref() != Some(&commit) {
            return Err("Git pairing ref did not confirm delivery".into());
        }
        Ok(())
    }

    pub fn receive(&self, kind: ArtifactKind) -> Result<Option<ReceivedArtifact>, String> {
        self.receive_inner(kind).map_err(|_| {
            format!(
                "could not read verified Git pairing {} artifact",
                kind.name()
            )
        })
    }

    fn receive_inner(&self, kind: ArtifactKind) -> Result<Option<ReceivedArtifact>, String> {
        let reference = self.reference(kind);
        let Some(commit) = self.remote_commit(&reference)? else {
            return Ok(None);
        };
        // Fetch one advertised ref without updating the vault's branches or
        // FETCH_HEAD; reject if it moved to a different commit while fetching.
        self.command(
            &[
                "fetch",
                "--no-tags",
                "--no-write-fetch-head",
                "--no-auto-maintenance",
                "--refmap=",
                "--",
                "origin",
                &reference,
            ],
            None,
        )?;
        if self.remote_commit(&reference)?.as_deref() != Some(&commit) {
            return Err("Git pairing ref changed during fetch".into());
        }
        let tree = self.command(&["ls-tree", &commit], None)?;
        let row = std::str::from_utf8(&tree).map_err(|_| "invalid pairing tree")?;
        let blob = row
            .strip_prefix("100644 blob ")
            .and_then(|row| row.strip_suffix(&format!("\t{ARTIFACT}\n")))
            .filter(|oid| is_commit_id(oid))
            .ok_or("invalid pairing tree")?;
        let size = self.command(&["cat-file", "-s", blob], None)?;
        let size: usize = std::str::from_utf8(&size)
            .map_err(|_| "invalid pairing blob size")?
            .trim()
            .parse()
            .map_err(|_| "invalid pairing blob size")?;
        if size > MAX_ARTIFACT {
            return Err("pairing artifact is too large".into());
        }
        let sealed = self.command(&["cat-file", "blob", blob], None)?;
        let bytes = decrypt_scrypt(&sealed, &SecretBytes::new(self.token.as_bytes()))
            .map_err(|_| "could not authenticate pairing artifact")?;
        Ok(Some(ReceivedArtifact {
            bytes,
            reference,
            commit,
        }))
    }

    /// Retire only the refs just read, never a newer or concurrent response.
    pub fn retire(
        &self,
        invitation: &ReceivedArtifact,
        response: &ReceivedArtifact,
    ) -> Result<(), String> {
        if invitation.reference != self.reference(ArtifactKind::Invitation)
            || response.reference != self.reference(ArtifactKind::Response)
        {
            return Err("invalid pairing refs to retire".into());
        }
        let invite_lease = format!(
            "--force-with-lease={}:{}",
            invitation.reference, invitation.commit
        );
        let response_lease = format!(
            "--force-with-lease={}:{}",
            response.reference, response.commit
        );
        let invite_delete = format!(":{}", invitation.reference);
        let response_delete = format!(":{}", response.reference);
        self.command(
            &[
                "push",
                "--atomic",
                "--no-follow-tags",
                "--recurse-submodules=no",
                &invite_lease,
                &response_lease,
                "--",
                "origin",
                &invite_delete,
                &response_delete,
            ],
            None,
        )?;
        Ok(())
    }

    /// Accepting a device must not include someone else's staged changes in
    /// the follow-up vault commit.
    pub fn require_clean_index(&self) -> Result<(), String> {
        self.command(&["diff", "--cached", "--quiet", "--"], None)
            .map(|_| ())
            .map_err(|_| "Git pairing requires an unstaged vault index".into())
    }

    fn reference(&self, kind: ArtifactKind) -> String {
        let locator = hex::encode(Sha256::digest(self.token));
        format!("refs/heads/symvault-pairing/{locator}/{}", kind.name())
    }

    fn remote_commit(&self, reference: &str) -> Result<Option<String>, String> {
        let output = git(
            Some(self.root),
            &[
                "ls-remote",
                "--exit-code",
                "--refs",
                "--",
                "origin",
                reference,
            ],
            None,
        )
        .map_err(|_| "could not inspect Git pairing ref")?;
        match output.status.code() {
            Some(2) => return Ok(None),
            Some(0) => {}
            _ => return Err("could not inspect Git pairing ref".into()),
        }
        let record = std::str::from_utf8(&output.stdout).map_err(|_| "invalid Git pairing ref")?;
        let (commit, actual) = record
            .strip_suffix('\n')
            .and_then(|row| row.split_once('\t'))
            .ok_or("invalid Git pairing ref")?;
        if actual != reference || !is_commit_id(commit) {
            return Err("invalid Git pairing ref".into());
        }
        Ok(Some(commit.to_owned()))
    }

    fn object_id(&self, args: &[&str], input: Option<&[u8]>) -> Result<String, String> {
        let output = self.command(args, input)?;
        let id = std::str::from_utf8(&output)
            .map_err(|_| "invalid Git pairing object id")?
            .trim();
        if !is_commit_id(id) {
            return Err("invalid Git pairing object id".into());
        }
        Ok(id.to_owned())
    }

    fn command(&self, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>, String> {
        let output = git(Some(self.root), args, input).map_err(|_| "Git pairing command failed")?;
        if !output.status.success() {
            return Err("Git pairing command failed".into());
        }
        Ok(output.stdout)
    }
}

fn check_url(url: &str, token: &str) -> Result<(), String> {
    if let Some(error) = crate::remote_url::userinfo_refusal(url) {
        return Err(error.replace(token, "[redacted]"));
    }
    if url.contains(token) {
        return Err("the pairing token must not be part of the remote URL".into());
    }
    if url.is_empty() || url.contains(['\r', '\n']) {
        return Err("invalid Git pairing origin".into());
    }
    Ok(())
}

fn git(root: Option<&Path>, args: &[&str], input: Option<&[u8]>) -> Result<Output, GitError> {
    let stdin = if let Some(bytes) = input {
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        file.rewind()?;
        Stdio::from(file)
    } else {
        Stdio::null()
    };
    let mut command = vec!["-c", "protocol.ext.allow=never"];
    command.extend_from_slice(args);
    run_process_with_timeout_and_input("git", &command, root, GIT_COMMAND_TIMEOUT, Some(stdin))
}
