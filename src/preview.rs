use std::path::Path;

const PATH_LIMIT: usize = 15;
const CHAR_LIMIT: usize = 160;

pub fn format_paths<'a>(paths: impl ExactSizeIterator<Item = &'a Path>) -> String {
    let omitted = paths.len().saturating_sub(PATH_LIMIT);
    let mut summary = format!(
        "Select up to 32 files or folders. Folders include nested files.\nPreview limit: {PATH_LIMIT} file paths. Files omitted from preview: {omitted}"
    );
    let mut listed = Vec::new();
    let mut shortened = false;
    for path in paths.take(PATH_LIMIT) {
        let path = path.to_string_lossy();
        let length = path.chars().count();
        if length > CHAR_LIMIT {
            shortened = true;
            let head = CHAR_LIMIT / 2;
            let tail = CHAR_LIMIT - head - 1;
            let mut line: String = path.chars().take(head).collect();
            line.push('…');
            line.extend(path.chars().skip(length - tail));
            listed.push(line);
        } else {
            listed.push(path.into_owned());
        }
    }
    if shortened {
        summary.push_str("\nAn ellipsis (…) marks a shortened path.");
    }
    if listed.is_empty() {
        listed.push("(no matching files)".to_owned());
    }
    format!("{summary}\n\n{}", listed.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_files_beyond_the_preview_limit() {
        for (total, omitted) in [(0, 0), (15, 0), (16, 1), (32, 17), (100_000, 99_985)] {
            let text = format_paths(std::iter::repeat_n(Path::new("sample.txt"), total));
            let (summary, list) = text.split_once("\n\n").unwrap();
            assert!(summary.contains("32 files or folders"));
            assert!(summary.contains("15 file paths"));
            assert!(summary.ends_with(&format!("Files omitted from preview: {omitted}")));
            if total == 0 {
                assert_eq!(list, "(no matching files)");
            } else {
                assert_eq!(list.lines().count(), total - omitted);
            }
        }
    }

    #[test]
    fn shortens_only_long_paths_and_keeps_the_filename_visible() {
        let exact = "界".repeat(160);
        let long = format!(r"C:\{}\🌙.txt", "界".repeat(160));
        let text = format_paths([Path::new(&exact), Path::new(&long)].into_iter());
        let (summary, list) = text.split_once("\n\n").unwrap();
        assert!(summary.contains("Files omitted from preview: 0"));
        assert!(summary.contains("shortened path"));
        let (first, second) = list.split_once('\n').unwrap();
        assert_eq!(first, exact);
        assert_eq!(second.chars().count(), 160);
        assert!(second.starts_with("C:\\"));
        assert!(second.contains('…'));
        assert!(second.ends_with(r"\🌙.txt"));
    }
}
