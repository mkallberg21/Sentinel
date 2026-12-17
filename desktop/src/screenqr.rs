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
    // rqrr 0.11.0 (the latest release) panics on some crafted images ("rotated perspective
    // can't fail", found by fuzzing, docs/FINDINGS.md F-22). A picture on screen is outside
    // input, so a panic here must not end the scan before the screenshot is zeroed: catch
    // it and report no codes for that screen.
    let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            let i = (y * width + x) * 4;
            ((rgba[i] as u32 * 299 + rgba[i + 1] as u32 * 587 + rgba[i + 2] as u32 * 114) / 1000) as u8
        });
        prepared.detect_grids().into_iter().filter_map(|g| g.decode().ok().map(|(_, s)| s)).collect::<Vec<String>>()
    }));
    let mut out = found.unwrap_or_default();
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

    /// F-22: an image that makes rqrr 0.11.0 panic, found by fuzzing
    /// (`fuzz/regressions/qr_image/d2692931204c`: two size bytes, then one grey byte per pixel).
    /// The scan must survive it and report no code.
    #[test]
    fn a_crafted_image_does_not_crash_the_scan() {
        let raw: &[u8] = include_bytes!("../../fuzz/regressions/qr_image/d2692931204c");
        let (w, h) = (raw[0] as usize % 96 + 21, raw[1] as usize % 96 + 21);
        let grey = &raw[2..2 + w * h];
        let rgba: Vec<u8> = grey.iter().flat_map(|&v| [v, v, v, 255]).collect();
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let direct = std::panic::catch_unwind(|| {
            rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| grey[y * w + x]).detect_grids().len()
        });
        std::panic::set_hook(prev);
        assert!(direct.is_err(), "control: the library itself still panics on this image");
        assert!(find_in_rgba(w, h, &rgba).is_empty());
    }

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
