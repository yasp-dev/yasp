//! Fonts and images (specification section 7). Images are decoded and encoded again, so
//! nothing hidden in the original file survives; fonts are checked table by table and fully
//! decompressed. Every file is renamed to its content hash.

use std::io::{Cursor, Read};

use sha2::{Digest, Sha256};

use crate::{BuiltFile, Problem};

pub(crate) const TOTAL_LIMIT: usize = 2 * 1024 * 1024;
const FONT_LIMIT: usize = 300 * 1024;
const IMAGE_LIMIT: usize = 400 * 1024;
const IMAGE_SIDE: u32 = 4096;
/// Uncompressed font data a WOFF2 file may expand to.
const FONT_EXPANDED_LIMIT: usize = 4 * 1024 * 1024;

/// Checks one file in `assets/` and returns its rewritten form.
pub(crate) fn check(
    name: &str,
    bytes: &[u8],
    is_font: bool,
    problems: &mut Vec<Problem>,
) -> Option<BuiltFile> {
    let mut p = |msg: String| {
        problems.push(Problem::new(name, None, "7", msg));
        None
    };
    let file = name.trim_start_matches("assets/");
    let (stem, ext) = file.rsplit_once('.').unwrap_or((file, ""));
    if stem.is_empty()
        || !stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return p(
            "asset names: letters, digits, hyphens and underscores, then an extension".into(),
        );
    }
    let (out, content_type) = match ext.to_ascii_lowercase().as_str() {
        "woff2" => {
            if !is_font {
                return p("this font isn't declared in [fonts]".into());
            }
            if bytes.len() > FONT_LIMIT {
                return p(format!(
                    "{} KB; fonts may be at most {} KB",
                    bytes.len() / 1024,
                    FONT_LIMIT / 1024
                ));
            }
            if let Err(e) = woff2(bytes) {
                return p(format!("not a valid WOFF2 font: {e}"));
            }
            (bytes.to_vec(), "font/woff2")
        }
        "png" | "webp" => {
            if bytes.len() > IMAGE_LIMIT {
                return p(format!(
                    "{} KB; images may be at most {} KB",
                    bytes.len() / 1024,
                    IMAGE_LIMIT / 1024
                ));
            }
            let res = if ext.eq_ignore_ascii_case("png") {
                png_rewrite(bytes)
            } else {
                webp_rewrite(bytes)
            };
            match res {
                Ok(b) => (
                    b,
                    if ext.eq_ignore_ascii_case("png") {
                        "image/png"
                    } else {
                        "image/webp"
                    },
                ),
                Err(e) => return p(format!("couldn't read this image: {e}")),
            }
        }
        _ => return p("assets may be .woff2 fonts or .png and .webp images".into()),
    };
    let hash = data_encoding::HEXLOWER.encode(&Sha256::digest(&out));
    Some(BuiltFile {
        name: format!("{stem}-{}.{}", &hash[..16], ext.to_ascii_lowercase()),
        content_type,
        bytes: out,
    })
}

fn png_rewrite(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = png::Decoder::new(Cursor::new(bytes));
    dec.set_transformations(png::Transformations::normalize_to_color8());
    dec.set_limits(png::Limits {
        bytes: 64 * 1024 * 1024,
    });
    let mut reader = dec.read_info().map_err(|e| e.to_string())?;
    let info = reader.info();
    if info.width > IMAGE_SIDE || info.height > IMAGE_SIDE {
        return Err(format!(
            "{}×{} px; the limit is {IMAGE_SIDE} px a side",
            info.width, info.height
        ));
    }
    if info.animation_control().is_some() {
        return Err("animated PNGs aren't allowed".into());
    }
    let mut buf = vec![0; reader.output_buffer_size().ok_or("image too large")?];
    let frame = reader.next_frame(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(frame.buffer_size());
    // to RGBA, whatever the source layout
    let rgba: Vec<u8> = match frame.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[1], c[2], 255])
            .collect(),
        png::ColorType::Grayscale => buf.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::GrayscaleAlpha => buf
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        png::ColorType::Indexed => return Err("unexpected palette output".into()),
    };
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, frame.width, frame.height);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::Balanced);
    let mut w = enc.write_header().map_err(|e| e.to_string())?;
    w.write_image_data(&rgba).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

fn webp_rewrite(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = image_webp::WebPDecoder::new(Cursor::new(bytes)).map_err(|e| e.to_string())?;
    if dec.is_animated() {
        return Err("animated WebP images aren't allowed".into());
    }
    let (w, h) = dec.dimensions();
    if w > IMAGE_SIDE || h > IMAGE_SIDE {
        return Err(format!("{w}×{h} px; the limit is {IMAGE_SIDE} px a side"));
    }
    let size = dec.output_buffer_size().ok_or("image too large")?;
    let mut buf = vec![0; size];
    dec.read_image(&mut buf).map_err(|e| e.to_string())?;
    let colour = if dec.has_alpha() {
        image_webp::ColorType::Rgba8
    } else {
        image_webp::ColorType::Rgb8
    };
    let mut out = Vec::new();
    image_webp::WebPEncoder::new(&mut out)
        .encode(&buf, w, h, colour)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Font tables a theme's fonts may contain.
const TABLES: &[&[u8; 4]] = &[
    b"cmap", b"head", b"hhea", b"hmtx", b"maxp", b"name", b"OS/2", b"post", b"glyf", b"loca",
    b"CFF ", b"CFF2", b"GDEF", b"GPOS", b"GSUB", b"kern", b"gasp", b"fpgm", b"prep", b"cvt ",
    b"STAT", b"fvar", b"gvar", b"avar", b"HVAR", b"MVAR", b"vhea", b"vmtx", b"meta", b"DSIG",
    b"hdmx", b"VORG", b"BASE", b"JSTF", b"cvar", b"LTSH", b"VDMX",
];

/// The known-tag table from the WOFF2 specification, by index.
const KNOWN_TAGS: [&[u8; 4]; 63] = [
    b"cmap", b"head", b"hhea", b"hmtx", b"maxp", b"name", b"OS/2", b"post", b"cvt ", b"fpgm",
    b"glyf", b"loca", b"prep", b"CFF ", b"VORG", b"EBDT", b"EBLC", b"gasp", b"hdmx", b"kern",
    b"LTSH", b"PCLT", b"VDMX", b"vhea", b"vmtx", b"BASE", b"GDEF", b"GPOS", b"GSUB", b"EBSC",
    b"JSTF", b"MATH", b"CBDT", b"CBLC", b"COLR", b"CPAL", b"SVG ", b"sbix", b"acnt", b"avar",
    b"bdat", b"bloc", b"bsln", b"cvar", b"fdsc", b"feat", b"fmtx", b"fvar", b"gvar", b"hsty",
    b"just", b"lcar", b"mort", b"morx", b"opbd", b"prop", b"trak", b"Zapf", b"Silf", b"Glat",
    b"Gloc", b"Feat", b"Sill",
];

/// Checks a WOFF2 file's header and table directory, refuses collections, metadata and
/// private data, and decompresses the font data in full to confirm it's exactly as long as
/// the directory says. Browsers then sanitise the font again before using it.
fn woff2(b: &[u8]) -> Result<(), String> {
    let u32_at = |o: usize| {
        b.get(o..o + 4)
            .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
            .ok_or("truncated header")
    };
    let u16_at = |o: usize| {
        b.get(o..o + 2)
            .map(|s| u16::from_be_bytes([s[0], s[1]]))
            .ok_or("truncated header")
    };
    if b.get(0..4) != Some(b"wOF2") {
        return Err("missing the wOF2 signature".into());
    }
    if &b[4..8] == b"ttcf" {
        return Err("font collections aren't allowed".into());
    }
    if u32_at(8)? as usize != b.len() {
        return Err("the length in the header doesn't match the file".into());
    }
    let tables = u16_at(12)? as usize;
    if tables == 0 || tables > 64 {
        return Err(format!("{tables} tables"));
    }
    if u16_at(14)? != 0 {
        return Err("reserved field isn't zero".into());
    }
    let compressed = u32_at(20)? as usize;
    if u32_at(28)? != 0 || u32_at(32)? != 0 || u32_at(40)? != 0 || u32_at(44)? != 0 {
        return Err("metadata and private data blocks aren't allowed".into());
    }
    let mut pos = 48;
    let mut expect = 0usize;
    let mut seen = Vec::new();
    for _ in 0..tables {
        let flags = *b.get(pos).ok_or("truncated table directory")?;
        pos += 1;
        let tag: [u8; 4] = if flags & 0x3f == 0x3f {
            let t = b.get(pos..pos + 4).ok_or("truncated table directory")?;
            pos += 4;
            [t[0], t[1], t[2], t[3]]
        } else {
            *KNOWN_TAGS[(flags & 0x3f) as usize]
        };
        if !TABLES.contains(&&tag) {
            return Err(format!(
                "table `{}` isn't allowed",
                String::from_utf8_lossy(&tag)
            ));
        }
        if seen.contains(&tag) {
            return Err(format!(
                "table `{}` appears twice",
                String::from_utf8_lossy(&tag)
            ));
        }
        seen.push(tag);
        let orig = base128(b, &mut pos)? as usize;
        let version = flags >> 6;
        let transformed = if &tag == b"glyf" || &tag == b"loca" {
            version == 0
        } else {
            version != 0
        };
        let len = if transformed {
            base128(b, &mut pos)? as usize
        } else {
            orig
        };
        expect = expect.checked_add(len).ok_or("table lengths overflow")?;
    }
    if expect > FONT_EXPANDED_LIMIT {
        return Err(format!(
            "expands to {} KB; the limit is {} KB",
            expect / 1024,
            FONT_EXPANDED_LIMIT / 1024
        ));
    }
    let data = b
        .get(pos..pos + compressed)
        .ok_or("compressed data runs past the end of the file")?;
    if b.len() > (pos + compressed + 3) & !3 {
        return Err("unexpected data after the font tables".into());
    }
    let mut out = Vec::with_capacity(expect);
    let mut dec = brotli::Decompressor::new(data, 4096).take(expect as u64 + 1);
    dec.read_to_end(&mut out)
        .map_err(|e| format!("font data doesn't decompress: {e}"))?;
    if out.len() != expect {
        return Err(format!(
            "font data decompresses to {} bytes; the directory says {expect}",
            out.len()
        ));
    }
    Ok(())
}

/// WOFF2's UIntBase128.
fn base128(b: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut acc: u32 = 0;
    for i in 0..5 {
        let byte = *b.get(*pos).ok_or("truncated table directory")?;
        *pos += 1;
        if i == 0 && byte == 0x80 {
            return Err("bad number encoding".into());
        }
        if acc & 0xFE00_0000 != 0 {
            return Err("number overflows".into());
        }
        acc = (acc << 7) | u32::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok(acc);
        }
    }
    Err("number too long".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_a_png_and_drops_extra_chunks() {
        // a 2×1 RGB PNG with a text chunk carrying a payload
        let mut src = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut src, 2, 1);
            enc.set_color(png::ColorType::Rgb);
            enc.add_text_chunk("Comment".into(), "<script>alert(1)</script>".into())
                .expect("test");
            let mut w = enc.write_header().expect("test");
            w.write_image_data(&[255, 0, 0, 0, 0, 255]).expect("test");
        }
        let mut problems = Vec::new();
        let f = check("assets/dot.png", &src, false, &mut problems).expect("test");
        assert!(problems.is_empty());
        assert!(f.name.starts_with("dot-") && f.name.ends_with(".png"));
        assert!(!f.bytes.windows(7).any(|w| w == b"<script"));
    }

    #[test]
    fn refuses_junk() {
        let mut problems = Vec::new();
        assert!(check("assets/x.png", b"not a png", false, &mut problems).is_none());
        assert!(check("assets/x.woff2", b"wOF2junk", true, &mut problems).is_none());
        assert!(check("assets/x.woff2", b"wOF2junk", false, &mut problems).is_none());
        assert!(check("assets/x.svg", b"<svg/>", false, &mut problems).is_none());
        assert!(check("assets/../x.png", b"", false, &mut problems).is_none());
        assert_eq!(problems.len(), 5);
    }

    #[test]
    fn accepts_the_bundled_fonts() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../yasp-web/assets/fonts");
        for f in [
            "plex-sans-400.woff2",
            "chakra-petch-700.woff2",
            "plex-mono-500.woff2",
        ] {
            let bytes = std::fs::read(format!("{dir}/{f}")).expect("test");
            woff2(&bytes).unwrap_or_else(|e| panic!("{f}: {e}"));
        }
    }
}
