//! Offline channel list parsing. Never follow links embedded in a list.
use serde::{Deserialize, Serialize};
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

pub const MAX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ROWS: usize = 5000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Channel {
    pub network: String,
    pub id: String,
    pub name: String,
    pub group: String,
    pub logo: String,
    pub tvg_id: String,
}

pub fn fold(text: &str) -> String {
    text.nfd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .collect()
}

fn clean(s: &str) -> String {
    s.trim()
        .chars()
        .take(512)
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\u{2028}' | '\u{2029}'))
        .collect()
}

fn target(raw: &str) -> Option<(&'static str, String)> {
    let raw = raw.trim();
    if let Some(id) = raw.strip_prefix("tvbus://") {
        return (!id.is_empty()
            && id.len() <= 504
            && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| ("tvbus", id.to_owned()));
    }
    let id = if let Some(id) = raw.strip_prefix("acestream://") {
        id
    } else if let Some((path, query)) = raw.split_once('?') {
        if !path.ends_with("/ace/getstream") && !path.ends_with("/ace/manifest.m3u8") {
            return None;
        }
        query.split('&').find_map(|p| p.strip_prefix("id="))?
    } else {
        raw
    };
    (id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| ("ace", id.to_ascii_lowercase()))
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub channels: Vec<Channel>,
    pub unsupported: usize,
}

impl Parsed {
    fn push(
        &mut self,
        raw: &str,
        name: &str,
        group: &str,
        logo: &str,
        tvg_id: &str,
    ) -> Result<(), &'static str> {
        let Some((network, id)) = target(raw) else {
            self.unsupported += 1;
            return Ok(());
        };
        if self.channels.len() >= MAX_ROWS {
            return Err("too_many_channels");
        }
        let mut name = clean(name);
        if name.is_empty() {
            name.clone_from(&id);
        }
        let logo = if logo.starts_with("https://") || logo.starts_with("http://") {
            clean(logo)
        } else {
            String::new()
        };
        self.channels.push(Channel {
            network: network.into(),
            id,
            name,
            group: clean(group),
            logo,
            tvg_id: clean(tvg_id),
        });
        Ok(())
    }

    fn w3u(&mut self, node: &serde_json::Value, group: &str) -> Result<(), &'static str> {
        let text = |key: &str| node[key].as_str().unwrap_or_default();
        if let Some(children) = node.as_array().or_else(|| node["stations"].as_array()) {
            for child in children {
                self.w3u(child, group)?;
            }
        }
        if let Some(groups) = node["groups"].as_array() {
            for child in groups {
                self.w3u(
                    child,
                    child["name"].as_str().map(str::trim).unwrap_or(group),
                )?;
            }
        }
        if node["url"].is_string() {
            self.push(
                text("url"),
                text("name"),
                group,
                text("image"),
                text("tvg-id"),
            )?;
        }
        Ok(())
    }
}

fn extinf(line: &str) -> (&str, &str) {
    let mut quoted = false;
    line.split_once(|c| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ',' && !quoted
    })
    .unwrap_or((line, ""))
}

fn attr<'a>(attrs: &'a str, key: &str) -> &'a str {
    attrs
        .split_once(key)
        .and_then(|(_, s)| s.split_once('"'))
        .map_or("", |(v, _)| v)
}

// Before the first separator, only the start of a record can open a quoted
// field. Mid-field quotes are literal, matching the csv reader.
fn csv_delimiter(input: &str) -> u8 {
    let mut bytes = input.bytes().peekable();
    let mut start = true;
    while let Some(byte) = bytes.next() {
        match byte {
            b',' | b';' => return byte,
            b'"' if start => {
                while let Some(inner) = bytes.next() {
                    if inner == b'"' && bytes.next_if_eq(&b'"').is_none() {
                        break;
                    }
                }
            }
            _ => {}
        }
        start = matches!(byte, b'\r' | b'\n');
    }
    b','
}

/// Accept extended M3U, W3U, one link per line and CSV with a link in either of the first two columns.
pub fn parse(input: &str) -> Result<Parsed, &'static str> {
    if input.len() > MAX_BYTES {
        return Err("list_too_large");
    }
    let input = input.trim_start_matches('\u{feff}').trim();
    let mut result = Parsed::default();
    let json = input
        .starts_with(['{', '['])
        .then(|| serde_json::from_str(input));
    if let Some(Ok(node)) = &json {
        result.w3u(node, "")?;
    } else if input.lines().map(str::trim_start).any(|line| {
        line.starts_with("#EXTINF:") || line.split_whitespace().next() == Some("#EXTM3U")
    }) {
        let mut meta = ("", "");
        for line in input.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(info) = line.strip_prefix("#EXTINF:") {
                meta = extinf(info);
            } else if !line.starts_with('#') {
                let (attrs, name) = std::mem::take(&mut meta);
                result.push(
                    line,
                    name,
                    attr(attrs, "group-title=\""),
                    attr(attrs, "tvg-logo=\""),
                    attr(attrs, "tvg-id=\""),
                )?;
            }
        }
    } else {
        let delimiter = csv_delimiter(input);
        let mut reader = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .has_headers(false)
            .flexible(true)
            .from_reader(input.as_bytes());
        for (i, row) in reader.records().enumerate() {
            let row = row.map_err(|_| "invalid_csv")?;
            let col = |n| row.get(n).unwrap_or_default().trim();
            let (link, name) = if target(col(0)).is_some() {
                (col(0), col(1))
            } else {
                if i == 0
                    && (col(0).eq_ignore_ascii_case("url") || col(1).eq_ignore_ascii_case("url"))
                    && target(col(1)).is_none()
                {
                    continue;
                }
                (col(1), col(0))
            };
            result.push(link, name, col(2), col(3), "")?;
        }
    }
    if json.is_some_and(|parsed| parsed.is_err()) && result.channels.is_empty() {
        return Err("invalid_w3u");
    }
    Ok(result)
}

pub fn playlist<'a>(base: &str, channels: impl IntoIterator<Item = &'a Channel>) -> String {
    use std::fmt::Write;
    let mut output = String::from("#EXTM3U\n");
    for c in channels {
        output.push_str("#EXTINF:-1");
        for (key, value) in [
            ("tvg-id", &c.tvg_id),
            ("tvg-logo", &c.logo),
            ("group-title", &c.group),
        ] {
            if !value.is_empty() {
                write!(output, " {key}=\"{value}\"").unwrap();
            }
        }
        writeln!(output, ",{}\n{base}/streams/{}/{}", c.name, c.network, c.id).unwrap();
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "0123456789abcdef0123456789abcdef01234567";
    #[test]
    fn formats_and_limits() {
        let parsed=parse(&format!(r#"{{"groups":[{{"name":"A","stations":[{{"name":"B\n#EXTINF","url":"acestream://{ID}"}}]}},{{"url":"https://example.org"}}]}}"#)).unwrap();
        assert_eq!(parsed.channels[0].group, "A");
        assert_eq!(parsed.unsupported, 1);
        assert_eq!(
            playlist("http://localhost", &parsed.channels)
                .lines()
                .count(),
            3
        );
        let csv = parse(&format!(
            "name,url,group\n\"A,B\",http://localhost/ace/getstream?id={ID}&x=1,C"
        ))
        .unwrap();
        assert_eq!(csv.channels[0].name, "A,B");
        assert_eq!(csv.channels[0].group, "C");
        assert_eq!(
            parse(&format!("{ID}\n").repeat(MAX_ROWS + 1)),
            Err("too_many_channels")
        );
        assert_eq!(parse(&"x".repeat(MAX_BYTES + 1)), Err("list_too_large"));
        assert_eq!(parse("tvbus://../invalid").unwrap().unsupported, 1);
    }

    #[test]
    fn csv_punctuation_and_comment_prefixed_links() {
        for name in ["[A]", "{A}", "#A"] {
            let parsed = parse(&format!("{name},acestream://{ID}")).unwrap();
            assert_eq!(parsed.channels[0].name, name);
        }
        for row in [
            format!(r#""A,B";acestream://{ID}"#),
            format!(r#"acestream://{ID};"A,B""#),
        ] {
            assert_eq!(parse(&row).unwrap().channels[0].name, "A,B");
        }
        for header in ["# comment", "#EXTM3U\n# comment"] {
            assert_eq!(parse(&format!("{header}\n{ID}")).unwrap().channels.len(), 1);
        }
        assert_eq!(parse("{broken"), Err("invalid_w3u"));
    }

    #[test]
    fn csv_literal_quotes_and_header_like_names() {
        for name in [r#"5" A"#, r#""A""B,C""#] {
            let parsed = parse(&format!("{name};acestream://{ID}")).unwrap();
            assert_eq!(parsed.channels[0].id, ID);
        }
        for row in [
            format!("URL,acestream://{ID}"),
            format!("acestream://{ID},URL"),
        ] {
            assert_eq!(parse(&row).unwrap().channels[0].name, "URL");
        }
        for header in ["name,url", "url,name"] {
            let parsed = parse(&format!("{header}\nA,{ID}")).unwrap();
            assert_eq!(parsed.unsupported, 0);
            assert_eq!(parsed.channels.len(), 1);
        }
    }
}
