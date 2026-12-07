use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::error::{CoreError, Result};

/// Normalizes a domain string to lowercase without trailing dots, scheme, path, or port.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }

    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once('?') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }

    let trimmed = s.trim_matches('.');
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return None;
    }

    Some(trimmed.to_string())
}

/// Efficient exact-or-subdomain domain set.
#[derive(Debug, Default, Clone)]
pub struct DomainSet {
    domains: HashSet<String>,
}

impl DomainSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, raw: &str) -> bool {
        if let Some(norm) = normalize_domain(raw) {
            self.domains.insert(norm)
        } else {
            false
        }
    }

    pub fn extend<I, S>(&mut self, iter: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for item in iter {
            self.insert(item.as_ref());
        }
    }

    /// Loads domains from a file supporting:
    /// - plain domain-per-line (`example.com`)
    /// - wildcard format (`*.example.com`, e.g. OISD `domainswild2`)
    /// - hosts-file syntax (`0.0.0.0 example.com` / `127.0.0.1 example.com`, e.g. StevenBlack)
    /// - Adblock / AdGuard syntax (`||example.com^`, e.g. HaGeZi / OISD ABP)
    pub fn load_file(&mut self, path: &Path) -> Result<usize> {
        let file = File::open(path).map_err(|source| CoreError::Io {
            path: Some(path.to_path_buf()),
            source,
        })?;
        let reader = BufReader::new(file);
        let mut added = 0usize;

        for line_res in reader.lines() {
            let line = line_res.map_err(|source| CoreError::Io {
                path: Some(path.to_path_buf()),
                source,
            })?;

            if let Some(candidate) = parse_blocklist_line(&line)
                && self.insert(candidate)
            {
                added += 1;
            }
        }

        Ok(added)
    }

    /// Returns the matched root/suffix domain if `domain` is in the set or is a subdomain of an entry.
    pub fn matched_domain(&self, domain: &str) -> Option<String> {
        let norm = normalize_domain(domain)?;
        let mut current = norm.as_str();
        loop {
            if self.domains.contains(current) {
                return Some(current.to_string());
            }
            match current.find('.') {
                Some(idx) => current = &current[idx + 1..],
                None => return None,
            }
        }
    }

    pub fn contains_or_subdomain(&self, domain: &str) -> bool {
        self.matched_domain(domain).is_some()
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    pub fn sorted_domains(&self) -> Vec<String> {
        let mut out: Vec<String> = self.domains.iter().cloned().collect();
        out.sort();
        out
    }
}

pub fn parse_blocklist_line(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with('!')
        || trimmed.starts_with("@@")
        || trimmed.starts_with('[')
    {
        return None;
    }

    let stripped = trimmed.split('#').next().unwrap_or("").trim();
    if stripped.is_empty() {
        return None;
    }

    // Adblock / AdGuard rule: `||example.com^` (ignore rules with path/options beyond `^`)
    if let Some(rest) = stripped.strip_prefix("||") {
        let domain = rest.strip_suffix('^').unwrap_or(rest);
        if domain.contains('/') || domain.contains('$') || domain.contains('*') || !domain.contains('.') {
            return None;
        }
        return filter_reserved_host(domain);
    }

    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    let raw_candidate = match tokens.as_slice() {
        [domain] => *domain,
        [ip, domain, ..] if *ip == "0.0.0.0" || *ip == "127.0.0.1" || *ip == "::" || *ip == "::1" => {
            *domain
        }
        _ => return None,
    };

    // OISD wildcard format: `*.example.com`
    let candidate = raw_candidate.strip_prefix("*.").unwrap_or(raw_candidate);
    if !candidate.contains('.') || candidate.contains('*') || candidate.contains('/') {
        return None;
    }

    filter_reserved_host(candidate)
}

fn filter_reserved_host(candidate: &str) -> Option<&str> {
    if candidate.eq_ignore_ascii_case("localhost")
        || candidate.eq_ignore_ascii_case("localhost.localdomain")
        || candidate.eq_ignore_ascii_case("broadcasthost")
        || candidate.eq_ignore_ascii_case("local")
        || candidate == "0.0.0.0"
    {
        return None;
    }
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn subdomain_matching_does_not_false_positive_on_suffix_strings() {
        let mut set = DomainSet::new();
        set.insert("chase.com");

        assert_eq!(set.matched_domain("chase.com").as_deref(), Some("chase.com"));
        assert_eq!(
            set.matched_domain("secure.login.chase.com.").as_deref(),
            Some("chase.com")
        );
        assert_eq!(set.matched_domain("notchase.com"), None);
    }

    #[test]
    fn loads_hosts_wildcard_adblock_and_plain_list_formats() {
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "# comment").unwrap();
        writeln!(tmp, "! adblock comment").unwrap();
        writeln!(tmp, "@@||allowed.example^").unwrap();
        writeln!(tmp, "0.0.0.0 localhost").unwrap();
        writeln!(tmp, "0.0.0.0 blocked-one.example # inline comment").unwrap();
        writeln!(tmp, "blocked-two.invalid").unwrap();
        writeln!(tmp, "127.0.0.1 blocked-three.test").unwrap();
        writeln!(tmp, "*.oisd-wild.example").unwrap();
        writeln!(tmp, "||hagezi-abp.example^").unwrap();

        let mut set = DomainSet::new();
        let count = set.load_file(tmp.path()).unwrap();

        assert_eq!(count, 5);
        assert!(set.contains_or_subdomain("sub.blocked-one.example"));
        assert!(set.contains_or_subdomain("blocked-two.invalid"));
        assert!(set.contains_or_subdomain("blocked-three.test"));
        assert!(set.contains_or_subdomain("www.oisd-wild.example"));
        assert!(set.contains_or_subdomain("cdn.hagezi-abp.example"));
        assert!(!set.contains_or_subdomain("allowed.example"));
        assert!(!set.contains_or_subdomain("localhost"));
    }
}
