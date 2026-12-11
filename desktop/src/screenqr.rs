//! QR from screen: find QR codes on the screens (a code in an email, a PDF invoice, a
//! web page, a photo of a parking-meter sticker) and check what they point to before the
//! user opens it with a phone. The screenshot stays in memory, is read for QR codes only,
//! and is zeroed straight after; nothing is saved or sent.

/// QR codes in an RGBA picture (`width * height * 4` bytes).
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn find_in_rgba(width: usize, height: usize, rgba: &[u8]) -> Vec<String> {
    if width == 0 || height == 0 || rgba.len() < width * height * 4 {
        return vec![];
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
        let i = (y * width + x) * 4;
        ((rgba[i] as u32 * 299 + rgba[i + 1] as u32 * 587 + rgba[i + 2] as u32 * 114) / 1000) as u8
    });
    let mut out: Vec<String> =
        prepared.detect_grids().into_iter().filter_map(|g| g.decode().ok().map(|(_, s)| s)).collect();
    out.dedup();
    out
}

/// Capture every screen and return the QR codes found.
#[cfg(target_os = "linux")]
pub fn scan_screens() -> Result<Vec<String>, String> {
    Err("reading the screen is not available on Linux yet; paste the link instead".into())
}

/// Capture every screen and return the QR codes found.
#[cfg(not(target_os = "linux"))]
pub fn scan_screens() -> Result<Vec<String>, String> {
    use zeroize::Zeroize;
    let monitors = xcap::Monitor::all().map_err(|e| format!("screen capture: {e}"))?;
    let mut found = vec![];
    for m in monitors {
        let img = m.capture_image().map_err(|e| format!("screen capture: {e}"))?;
        let (w, h) = (img.width() as usize, img.height() as usize);
        let mut raw = img.into_raw();
        for s in find_in_rgba(w, h, &raw) {
            if !found.contains(&s) {
                found.push(s);
            }
        }
        raw.zeroize();
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(text: &str, scale: usize, margin: usize) -> (usize, usize, Vec<u8>) {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let n = code.width();
        let colors = code.to_colors();
        let size = (n + 2 * margin) * scale;
        let mut rgba = vec![255u8; size * size * 4];
        for y in 0..n {
            for x in 0..n {
                if colors[y * n + x] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let i = (((y + margin) * scale + dy) * size + (x + margin) * scale + dx) * 4;
                            rgba[i..i + 3].copy_from_slice(&[0, 0, 0]);
                        }
                    }
                }
            }
        }
        (size, size, rgba)
    }

    #[test]
    fn finds_a_qr_code_in_a_picture() {
        let (w, h, px) = render("https://yeti-clearance.shop/pay", 6, 4);
        assert_eq!(find_in_rgba(w, h, &px), vec!["https://yeti-clearance.shop/pay".to_string()]);
        assert!(find_in_rgba(w, h, &vec![255u8; w * h * 4]).is_empty());
    }
}
