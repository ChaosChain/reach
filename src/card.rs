//! The share image. Drawn only from the public counts, with a fixed layout
//! and font, so equal counts give equal bytes.
use crate::share::{lines, Share};
use fontdue::{Font, FontSettings};

const W: usize = 1200;
const H: usize = 630;
const PAPER: u8 = 250;
const INK: u8 = 17;
const SOFT: u8 = 96;

struct Canvas(Vec<u8>);

impl Canvas {
    fn blend(&mut self, x: i32, y: i32, ink: u8, cover: u8) {
        if x >= 0 && y >= 0 && (x as usize) < W && (y as usize) < H {
            let p = &mut self.0[y as usize * W + x as usize];
            let (a, b, c) = (u32::from(*p), u32::from(ink), u32::from(cover));
            *p = ((a * (255 - c) + b * c + 127) / 255) as u8;
        }
    }
    fn text(&mut self, font: &Font, size: f32, x: f32, base: i32, ink: u8, s: &str) -> f32 {
        let mut x = x;
        for ch in s.chars() {
            let (m, bitmap) = font.rasterize(ch, size);
            let (left, top) = (x.round() as i32 + m.xmin, base - m.height as i32 - m.ymin);
            for (i, cover) in bitmap.iter().enumerate() {
                self.blend(left + (i % m.width) as i32, top + (i / m.width) as i32, ink, *cover);
            }
            x += m.advance_width;
        }
        x
    }
    /// A ring with soft edges. `gap` leaves the upper right open.
    fn ring(&mut self, cx: f32, cy: f32, r: f32, thick: f32, ink: u8, gap: bool) {
        let e = (r + thick) as i32 + 2;
        for y in -e..=e {
            for x in -e..=e {
                let (fx, fy) = (x as f32, y as f32);
                if gap && fx > 0.0 && fy < 0.0 && fx > -fy * 0.27 && -fy > fx * 0.27 {
                    continue;
                }
                let d = ((fx * fx + fy * fy).sqrt() - r).abs();
                let cover = (thick / 2.0 + 0.5 - d).clamp(0.0, 1.0);
                self.blend(cx as i32 + x, cy as i32 + y, ink, (cover * 255.0) as u8);
            }
        }
    }
}

fn wrap(font: &Font, size: f32, room: f32, s: &str) -> Vec<String> {
    let wide = |t: &str| t.chars().map(|c| font.metrics(c, size).advance_width).sum::<f32>();
    let mut out = vec![String::new()];
    for w in s.split(' ') {
        let last = out.last_mut().expect("never empty");
        let next = if last.is_empty() { w.to_string() } else { format!("{last} {w}") };
        if !last.is_empty() && wide(&next) > room { out.push(w.into()) } else { *last = next }
    }
    out
}

pub fn png(s: &Share) -> Result<Vec<u8>, String> {
    let load = |b: &[u8]| Font::from_bytes(b, FontSettings::default()).map_err(|e| e.to_string());
    let regular = load(include_bytes!("../assets/GeistMono-Regular.ttf"))?;
    let bold = load(include_bytes!("../assets/GeistMono-Bold.ttf"))?;
    let mut c = Canvas(vec![PAPER; W * H]);
    let (head, rest) = lines(s);

    c.ring(100.0, 96.0, 24.0, 3.0, INK, false);
    c.ring(100.0, 96.0, 13.0, 5.0, INK, true);
    c.ring(100.0, 96.0, 2.0, 4.0, INK, false);
    c.text(&bold, 30.0, 146.0, 106, INK, "Worldline Reach");

    // One sentence per line when both don't fit on one.
    let mut title = wrap(&bold, 60.0, 1050.0, &head);
    if title.len() > 1 {
        title = head.split_inclusive(". ").flat_map(|part| wrap(&bold, 60.0, 1050.0, part.trim_end())).collect();
    }
    let mut y = if title.len() > 2 { 222 } else { 262 };
    for l in title {
        c.text(&bold, 60.0, 76.0, y, INK, &l);
        y += 74;
    }
    y = y.max(400) + 8;
    for l in rest {
        c.text(&regular, 27.0, 76.0, y, SOFT, &l);
        y += 44;
    }
    c.text(&regular, 23.0, 76.0, 574, SOFT, "Local configuration scan");

    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, W as u32, H as u32);
    enc.set_color(png::ColorType::Grayscale);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().and_then(|mut w| w.write_image_data(&c.0)).map_err(|e| e.to_string())?;
    Ok(out)
}
