//! Path parameters for routes that serve every status page. Those routes are mounted at the
//! root and again under `/p/{page}`, so a handler sees one more parameter on a page's own
//! address; extracting by name ignores it, where a bare `Path<String>` would fail.

use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct Id {
    pub id: String,
}

#[derive(Deserialize)]
pub(crate) struct Slug {
    pub slug: String,
}

#[derive(Deserialize)]
pub(crate) struct Token {
    pub token: String,
}

#[derive(Deserialize)]
pub(crate) struct SlugDate {
    pub slug: String,
    pub date: String,
}
