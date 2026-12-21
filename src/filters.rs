use crate::AppResult;
use serde::{Deserialize, Serialize};
use std::fs::Metadata;
use std::path::Path;
use std::time::{Duration, SystemTime};

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileFilters {
    #[serde(default)]
    pub include_extensions: Vec<String>,
    #[serde(default)]
    pub older_than_days: Option<u32>,
    #[serde(default)]
    pub exclude_names: Vec<String>,
}

fn valid_extension(extension: &str) -> bool {
    (1..=32).contains(&extension.len())
        && extension
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn valid_exclusion(pattern: &str) -> bool {
    (1..=128).contains(&pattern.chars().count())
        && !pattern
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\\' | '/' | ':' | '<' | '>' | '"' | '|'))
}

impl FileFilters {
    pub fn add_extension(&mut self, input: &str) -> AppResult<()> {
        let extension = input.strip_prefix('.').unwrap_or(input);
        if !valid_extension(extension) {
            return Err(
                "extensions must contain 1-32 letters, digits, hyphens, or underscores".into(),
            );
        }
        let normalized = extension.to_ascii_lowercase();
        if !self.include_extensions.contains(&normalized) {
            self.include_extensions.push(normalized);
        }
        self.validate()
    }

    pub fn add_exclusion(&mut self, pattern: &str) -> AppResult<()> {
        if !valid_exclusion(pattern) {
            return Err("name exclusions must be 1-128 characters without path separators or control characters".into());
        }
        if !self.exclude_names.iter().any(|item| item == pattern) {
            self.exclude_names.push(pattern.to_owned());
        }
        self.validate()
    }

    pub fn validate(&self) -> AppResult<()> {
        if self.include_extensions.len() > 32 || self.exclude_names.len() > 32 {
            return Err("a profile supports at most 32 extensions and 32 name exclusions".into());
        }
        if self
            .older_than_days
            .is_some_and(|days| !(1..=36_500).contains(&days))
        {
            return Err("file age must be 1-36500 days".into());
        }
        for extension in &self.include_extensions {
            if !valid_extension(extension) {
                return Err("profile contains an invalid extension".into());
            }
        }
        for pattern in &self.exclude_names {
            if !valid_exclusion(pattern) {
                return Err("profile contains an invalid name exclusion".into());
            }
        }
        Ok(())
    }

    pub fn matches(&self, path: &Path, metadata: &Metadata, now: SystemTime) -> AppResult<bool> {
        if !self.include_extensions.is_empty() {
            let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
                return Ok(false);
            };
            if !self
                .include_extensions
                .iter()
                .any(|value| value.eq_ignore_ascii_case(extension))
            {
                return Ok(false);
            }
        }
        if let Some(days) = self.older_than_days {
            let cutoff = now
                .checked_sub(Duration::from_secs(u64::from(days) * 86_400))
                .ok_or("file age cutoff is unavailable")?;
            if metadata.modified()? > cutoff {
                return Ok(false);
            }
        }
        if !self.exclude_names.is_empty() {
            let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
                return Ok(false);
            };
            if self
                .exclude_names
                .iter()
                .any(|pattern| wildcard_match(pattern, name))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    let lower_name: Vec<char> = name.to_lowercase().chars().collect();
    if match_tokens(&pattern.to_lowercase(), &lower_name, |a, b| a == b) {
        return true;
    }

    // Keep every legacy exclusion. If lowercasing expanded a name (e.g. İ),
    // also let each '?' consume one original scalar for the entire match.
    if !pattern.contains('?') || name.chars().count() == lower_name.len() {
        return false;
    }
    let original: Vec<char> = name.chars().collect();
    match_tokens(pattern, &original, |a, b| {
        a.to_lowercase().eq(b.to_lowercase())
    })
}

fn match_tokens(pattern: &str, name: &[char], literal_eq: impl Fn(char, char) -> bool) -> bool {
    let mut matched = vec![false; name.len() + 1];
    matched[0] = true;
    for token in pattern.chars() {
        if token == '*' {
            for index in 1..matched.len() {
                matched[index] = matched[index] || matched[index - 1];
            }
        } else {
            for index in (1..matched.len()).rev() {
                matched[index] =
                    matched[index - 1] && (token == '?' || literal_eq(token, name[index - 1]));
            }
            matched[0] = false;
        }
    }
    matched[name.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_only_match_a_single_file_name() {
        assert!(wildcard_match("report-*.TXT", "Report-2026.txt"));
        assert!(wildcard_match("backup-?.zip", "backup-1.zip"));
        assert!(!wildcard_match("backup-?.zip", "backup-10.zip"));
        assert!(!wildcard_match("*.tmp", "keep.txt"));
        assert!(wildcard_match("*", "any-name"));
    }

    #[test]
    fn question_mark_matches_one_original_scalar() {
        for name in ["A.log", "界.log", "🌙.log", "İ.log"] {
            assert!(wildcard_match("?.LOG", name));
        }
        assert!(wildcard_match("arc*-?.LOG", "Archive-İ.log"));
        assert!(!wildcard_match("?.log", ".log"));
        assert!(!wildcard_match("?.log", "İx.log"));
        assert!(!wildcard_match("?.log", "İ.txt"));
        assert!(!wildcard_match("?.log", "i\u{307}.log"));
    }

    #[test]
    fn exclusions_keep_legacy_matches_without_mixing_character_counts() {
        assert!(wildcard_match("??.log", "İ.log"));
        assert!(wildcard_match("i?.LOG", "İ.log"));
        assert!(wildcard_match("i\u{307}.log", "İ.log"));
        assert!(wildcard_match("İ?.log", "İİ.log"));
        assert!(!wildcard_match("i?.log", "İİ.log"));
        assert!(!wildcard_match("???.log", "İİ.log"));
    }

    #[test]
    fn name_exclusion_limit_counts_characters() {
        let mut filters = FileFilters::default();
        filters.add_exclusion(&"界".repeat(128)).unwrap();
        let too_long = "界".repeat(129);
        assert!(filters.add_exclusion(&too_long).is_err());
        filters.exclude_names.push(too_long);
        assert!(filters.validate().is_err());
    }

    #[test]
    fn filter_inputs_are_bounded_and_names_cannot_be_paths() {
        let mut filters = FileFilters::default();
        filters.add_extension(".LOG").unwrap();
        filters.add_extension("log").unwrap();
        assert_eq!(filters.include_extensions, vec!["log"]);
        assert!(filters.add_extension("../txt").is_err());
        assert!(filters.add_exclusion("../private*").is_err());
        filters.older_than_days = Some(0);
        assert!(filters.validate().is_err());
    }
}
