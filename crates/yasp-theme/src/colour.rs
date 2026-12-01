//! Just enough colour handling for the accessibility rules: parsing the colour forms the
//! specification allows, compositing, WCAG contrast and OKLCH lightness and hue.

/// An sRGB colour with alpha, channels in 0..=1.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rgba {
    pub r: f64,
    pub g: f64,
    pub b: f64,
    pub a: f64,
}

impl Rgba {
    /// This colour over an opaque `under`.
    pub fn over(self, under: Self) -> Self {
        let a = self.a;
        Self {
            r: self.r * a + under.r * (1.0 - a),
            g: self.g * a + under.g * (1.0 - a),
            b: self.b * a + under.b * (1.0 - a),
            a: 1.0,
        }
    }

    fn luminance(self) -> f64 {
        let lin = |c: f64| {
            if c <= 0.040_45 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b)
    }

    /// OKLCH lightness (0..=1), chroma and hue in degrees.
    pub fn oklch(self) -> (f64, f64, f64) {
        let lin = |c: f64| {
            if c <= 0.040_45 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        let (r, g, b) = (lin(self.r), lin(self.g), lin(self.b));
        let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
        let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
        let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
        let ll = 0.210_454_255_3 * l + 0.793_617_785 * m - 0.004_072_046_8 * s;
        let aa = 1.977_998_495_1 * l - 2.428_592_205 * m + 0.450_593_709_9 * s;
        let bb = 0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766 * s;
        let c = aa.hypot(bb);
        let h = bb.atan2(aa).to_degrees().rem_euclid(360.0);
        (ll, c, h)
    }

    fn from_oklch(l: f64, c: f64, h: f64, a: f64) -> Self {
        let (aa, bb) = (c * h.to_radians().cos(), c * h.to_radians().sin());
        let l_ = (l + 0.396_337_777_4 * aa + 0.215_803_757_3 * bb).powi(3);
        let m_ = (l - 0.105_561_345_8 * aa - 0.063_854_172_8 * bb).powi(3);
        let s_ = (l - 0.089_484_177_5 * aa - 1.291_485_548 * bb).powi(3);
        let r = 4.076_741_662_1 * l_ - 3.307_711_591_3 * m_ + 0.230_969_929_2 * s_;
        let g = -1.268_438_004_6 * l_ + 2.609_757_401_1 * m_ - 0.341_319_396_5 * s_;
        let b = -0.004_196_086_3 * l_ - 0.703_418_614_7 * m_ + 1.707_614_701 * s_;
        let enc = |c: f64| {
            let c = c.clamp(0.0, 1.0);
            if c <= 0.003_130_8 {
                12.92 * c
            } else {
                1.055 * c.powf(1.0 / 2.4) - 0.055
            }
        };
        Self {
            r: enc(r),
            g: enc(g),
            b: enc(b),
            a,
        }
    }
}

/// WCAG 2 contrast ratio of two opaque colours.
pub fn contrast(a: Rgba, b: Rgba) -> f64 {
    let (la, lb) = (a.luminance(), b.luminance());
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Parses `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()`/`rgba()`, `hsl()`/`hsla()`,
/// `oklch()`, `transparent`, `white` and `black`. `None` for anything else.
pub fn parse(s: &str) -> Option<Rgba> {
    let s = s.trim().to_ascii_lowercase();
    match s.as_str() {
        "transparent" => {
            return Some(Rgba {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.0,
            });
        }
        "white" => {
            return Some(Rgba {
                r: 1.0,
                g: 1.0,
                b: 1.0,
                a: 1.0,
            });
        }
        "black" => {
            return Some(Rgba {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 1.0,
            });
        }
        _ => {}
    }
    if let Some(hex) = s.strip_prefix('#') {
        return parse_hex(hex);
    }
    let (name, args) = s.split_once('(')?;
    let args = args.strip_suffix(')')?;
    let (main, alpha) = match args.split_once('/') {
        Some((m, a)) => (m, Some(a.trim())),
        None => (args, None),
    };
    let mut parts: Vec<&str> = main
        .split([',', ' '])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    let alpha = match (alpha, parts.len()) {
        (Some(a), 3) => num_or_pct(a, 1.0)?,
        (None, 4) => num_or_pct(parts.pop()?, 1.0)?,
        (None, 3) => 1.0,
        _ => return None,
    };
    match name.trim() {
        "rgb" | "rgba" => Some(Rgba {
            r: num_or_pct(parts[0], 255.0)? / 255.0,
            g: num_or_pct(parts[1], 255.0)? / 255.0,
            b: num_or_pct(parts[2], 255.0)? / 255.0,
            a: alpha,
        })
        .filter(valid),
        "hsl" | "hsla" => {
            let h = parts[0].trim_end_matches("deg").parse::<f64>().ok()?;
            let sat = parts[1].strip_suffix('%')?.parse::<f64>().ok()? / 100.0;
            let lig = parts[2].strip_suffix('%')?.parse::<f64>().ok()? / 100.0;
            let c = (1.0 - (2.0 * lig - 1.0).abs()) * sat;
            let hp = h.rem_euclid(360.0) / 60.0;
            let x = c * (1.0 - (hp % 2.0 - 1.0).abs());
            let (r, g, b) = match hp as u32 {
                0 => (c, x, 0.0),
                1 => (x, c, 0.0),
                2 => (0.0, c, x),
                3 => (0.0, x, c),
                4 => (x, 0.0, c),
                _ => (c, 0.0, x),
            };
            let m = lig - c / 2.0;
            Some(Rgba {
                r: r + m,
                g: g + m,
                b: b + m,
                a: alpha,
            })
            .filter(valid)
        }
        "oklch" => {
            let l = num_or_pct(parts[0], 1.0)?;
            let c = parts[1].parse::<f64>().ok()?;
            let h = parts[2].trim_end_matches("deg").parse::<f64>().ok()?;
            Some(Rgba::from_oklch(l, c, h, alpha)).filter(valid)
        }
        _ => None,
    }
}

fn valid(c: &Rgba) -> bool {
    [c.r, c.g, c.b, c.a].iter().all(|v| (0.0..=1.0).contains(v))
}

/// `50%` → `scale / 2`; a plain number as is.
fn num_or_pct(s: &str, scale: f64) -> Option<f64> {
    match s.strip_suffix('%') {
        Some(p) => Some(p.parse::<f64>().ok()? / 100.0 * scale),
        None => s.parse::<f64>().ok(),
    }
}

fn parse_hex(hex: &str) -> Option<Rgba> {
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let digit = |i: usize, n: usize| u8::from_str_radix(&hex[i..i + n], 16).ok();
    let (r, g, b, a) = match hex.len() {
        3 | 4 => {
            let d = |i| digit(i, 1).map(|v| v * 17);
            (
                d(0)?,
                d(1)?,
                d(2)?,
                if hex.len() == 4 { d(3)? } else { 255 },
            )
        }
        6 | 8 => (
            digit(0, 2)?,
            digit(2, 2)?,
            digit(4, 2)?,
            if hex.len() == 8 { digit(6, 2)? } else { 255 },
        ),
        _ => return None,
    };
    let f = |v: u8| f64::from(v) / 255.0;
    Some(Rgba {
        r: f(r),
        g: f(g),
        b: f(b),
        a: f(a),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_measures() {
        let white = parse("#fff").expect("test");
        let black = parse("rgb(0 0 0)").expect("test");
        assert!((contrast(white, black) - 21.0).abs() < 0.01);
        assert_eq!(parse("rgba(255,255,255,.5)").expect("test").a, 0.5);
        assert!(parse("hsl(0 100% 50%)").expect("test").r > 0.99);
        let red = parse("oklch(62.8% 0.2577 29.23)").expect("test");
        assert!(red.r > 0.95 && red.g < 0.05, "{red:?}");
        assert!(
            parse("#12345").is_none()
                && parse("url(x)").is_none()
                && parse("rgb(300,0,0)").is_none()
        );
        let (l, _, _) = parse("#808080").expect("test").oklch();
        assert!((l - 0.5999).abs() < 0.01);
    }
}
