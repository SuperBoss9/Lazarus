//! Only a canonical public GitHub repository URL may reach the OS URL handler.
//! Shared with build.rs; raw git configuration is never embedded or logged.
pub fn github_repository(remote: &str) -> Option<String> {
    if remote.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let path = if let Some(rest) = remote.strip_prefix("https://") {
        let (authority, path) = rest.split_once('/')?;
        if authority.rsplit('@').next()? != "github.com" {
            return None;
        }
        path
    } else if let Some(path) = remote.strip_prefix("git@github.com:") {
        path
    } else {
        remote.strip_prefix("ssh://git@github.com/")?
    };
    let path = path.strip_suffix(".git").unwrap_or(path);
    let (owner, repo) = path.split_once('/')?;
    if [owner, repo].iter().any(|part| {
        part.is_empty()
            || matches!(*part, "." | "..")
            || !part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    }) {
        return None;
    }
    Some(format!("https://github.com/{owner}/{repo}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_supported_remotes_without_credentials() {
        for remote in [
            "https://github.com/example/project.git",
            "https://sample-user:sample-password@github.com/example/project.git",
            "git@github.com:example/project.git",
            "ssh://git@github.com/example/project",
        ] {
            assert_eq!(
                github_repository(remote).as_deref(),
                Some("https://github.com/example/project")
            );
        }
    }

    #[test]
    fn rejects_unsafe_or_non_repository_urls() {
        for remote in [
            "http://github.com/example/project",
            "https://github.com.evil.example/example/project",
            "https://github.com@example.invalid/example/project",
            "https://github.com:443/example/project",
            "https://github.com/example/project?token=sample",
            "https://github.com/example/project#fragment",
            "https://github.com/example/../project",
            "https://github.com/example/%2e%2e",
            "https://github.com/example/..",
            "https://github.com//project",
            "https://github.com/example/project\n",
            "file:///example/project",
        ] {
            assert!(github_repository(remote).is_none());
        }
    }
}
