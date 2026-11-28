//! Incident messages are Markdown. Pages and emails show sanitised HTML; push notifications
//! and plain-text mail show text.

/// Markdown to sanitised HTML: a small allowlist, links get `rel=noopener nofollow`.
#[must_use]
pub fn to_html(md: &str) -> String {
    let parser = pulldown_cmark::Parser::new_ext(md, pulldown_cmark::Options::ENABLE_STRIKETHROUGH);
    let mut raw = String::new();
    pulldown_cmark::html::push_html(&mut raw, parser);
    ammonia::Builder::default()
        .tags(
            [
                "p",
                "a",
                "strong",
                "em",
                "code",
                "pre",
                "ul",
                "ol",
                "li",
                "blockquote",
                "br",
                "del",
            ]
            .into(),
        )
        .link_rel(Some("noopener nofollow"))
        .url_schemes(["http", "https", "mailto"].into())
        .clean(&raw)
        .to_string()
}

/// Markdown to plain text: formatting marks dropped, links kept as `text (url)`.
#[must_use]
pub fn to_text(md: &str) -> String {
    use pulldown_cmark::{Event, Parser, Tag, TagEnd};
    let mut out = String::new();
    let mut link: Option<String> = None;
    for ev in Parser::new(md) {
        match ev {
            Event::Text(t) | Event::Code(t) => out.push_str(&t),
            Event::SoftBreak | Event::HardBreak => out.push('\n'),
            Event::Start(Tag::Item) => out.push_str("- "),
            Event::End(
                TagEnd::Paragraph | TagEnd::Item | TagEnd::CodeBlock | TagEnd::Heading(_),
            ) => {
                out.push('\n');
            }
            Event::Start(Tag::Link { dest_url, .. }) => link = Some(dest_url.to_string()),
            Event::End(TagEnd::Link) => {
                if let Some(u) = link.take() {
                    out.push_str(&format!(" ({u})"));
                }
            }
            _ => {}
        }
    }
    let mut text = out.trim().to_owned();
    while text.contains("\n\n\n") {
        text = text.replace("\n\n\n", "\n\n");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_is_sanitised_and_text_is_plain() {
        let md = "We **found** it. See [status](https://x.example/s).\n\n<script>alert(1)</script>\n\n- one\n- two";
        let h = to_html(md);
        assert!(h.contains("<strong>found</strong>") && !h.contains("<script"));
        assert!(h.contains("rel=\"noopener nofollow\""));
        let t = to_text(md);
        assert!(t.starts_with("We found it. See status (https://x.example/s)."));
        assert!(t.contains("- one\n- two"));
    }
}
