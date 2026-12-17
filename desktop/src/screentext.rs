//! Screenshot check: a screenshot of a text, a chat or an email, copied to the clipboard
//! (Windows: Win+Shift+S), is read with the operating system's own text recognition on
//! this computer and its text is checked as a message. Nothing is saved or sent; the
//! picture is zeroed after reading, including the copies handed to Windows.
//!
//! Windows only for now: `Windows.Media.Ocr` is built in. macOS (Vision) and Linux have
//! no reader here yet.

/// Text lines read from a greyscale picture (`width * height` bytes), top to bottom.
#[cfg(windows)]
pub fn read_grey(width: usize, height: usize, grey: &[u8]) -> Result<String, String> {
    use windows::core::Interface;
    use windows::Graphics::Imaging::{BitmapBufferAccessMode, BitmapPixelFormat, SoftwareBitmap};
    use windows::Media::Ocr::OcrEngine;
    use windows::Storage::Streams::DataWriter;
    use windows::Win32::System::WinRT::{IBufferByteAccess, IMemoryBufferByteAccess};

    if width == 0 || height == 0 || grey.len() < width * height {
        return Err("no picture".into());
    }
    let e = |e: windows::core::Error| format!("text recognition: {}", e.message());
    let engine = OcrEngine::TryCreateFromUserProfileLanguages()
        .map_err(|_| "Windows has no text recognition language installed (Settings, Time and language, Language: add the optical character recognition feature)".to_string())?;
    let max = OcrEngine::MaxImageDimension().map_err(e)? as usize;
    if width > max || height > max {
        return Err(format!("the picture is larger than {max} pixels on a side"));
    }
    let writer = DataWriter::new().map_err(e)?;
    writer.WriteBytes(&grey[..width * height]).map_err(e)?;
    let buffer = writer.DetachBuffer().map_err(e)?;
    let bitmap = SoftwareBitmap::CreateCopyFromBuffer(&buffer, BitmapPixelFormat::Gray8, width as i32, height as i32)
        .map_err(e)?;
    let read = engine.RecognizeAsync(&bitmap).and_then(|op| op.join()).map_err(e);

    // Zero the two copies Windows holds: the buffer written above and the bitmap's own.
    // SAFETY: recognition has finished (joined above). Each pointer comes from the object's
    // own byte-access interface together with its length, and the object is alive and
    // locked for writing (the bitmap) while its bytes are zeroed.
    unsafe {
        if let Ok(access) = buffer.cast::<IBufferByteAccess>() {
            if let (Ok(p), Ok(n)) = (access.Buffer(), buffer.Length()) {
                std::ptr::write_bytes(p, 0, n as usize);
            }
        }
        if let Ok(locked) = bitmap.LockBuffer(BitmapBufferAccessMode::Write) {
            if let Ok(reference) = locked.CreateReference() {
                if let Ok(access) = reference.cast::<IMemoryBufferByteAccess>() {
                    let mut p = std::ptr::null_mut();
                    let mut n = 0u32;
                    if access.GetBuffer(&mut p, &mut n).is_ok() && !p.is_null() {
                        std::ptr::write_bytes(p, 0, n as usize);
                    }
                }
                let _ = reference.Close();
            }
            let _ = locked.Close();
        }
        let _ = bitmap.Close();
    }

    let result = read?;
    let mut lines = vec![];
    for line in result.Lines().map_err(e)? {
        lines.push(line.Text().map_err(e)?.to_string_lossy());
    }
    Ok(lines.join("\n").trim().to_string())
}

#[cfg(not(windows))]
pub fn read_grey(_width: usize, _height: usize, _grey: &[u8]) -> Result<String, String> {
    Err("reading text in a picture is available on Windows for now; paste the text instead".into())
}

/// RGBA to greyscale (the same weights the QR reader uses).
pub fn grey_of_rgba(width: usize, height: usize, rgba: &[u8]) -> Vec<u8> {
    let n = (width * height).min(rgba.len() / 4);
    let mut g = Vec::with_capacity(n);
    let (pixels, _) = rgba[..n * 4].as_chunks::<4>();
    for p in pixels {
        g.push(((p[0] as u32 * 299 + p[1] as u32 * 587 + p[2] as u32 * 114) / 1000) as u8);
    }
    g
}

/// The picture on the clipboard, read and zeroed: its text, or an explanation.
pub fn read_clipboard_picture() -> Result<String, String> {
    use zeroize::Zeroize;
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("clipboard: {e}"))?;
    let img = cb.get_image().map_err(|_| {
        "No picture on the clipboard. Take a screenshot with Win+Shift+S first, then try again.".to_string()
    })?;
    let (w, h) = (img.width, img.height);
    let mut rgba = img.bytes.into_owned();
    let mut grey = grey_of_rgba(w, h, &rgba);
    rgba.zeroize();
    let text = read_grey(w, h, &grey);
    grey.zeroize();
    text
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use ab_glyph::{Font, FontRef, PxScale, ScaleFont};

    /// Black text on white, one line per row, drawn with Arial from the Windows fonts.
    fn picture(lines: &[&str]) -> (usize, usize, Vec<u8>) {
        let data = std::fs::read(r"C:\Windows\Fonts\arial.ttf").expect("Arial");
        let font = FontRef::try_from_slice(&data).unwrap();
        let scaled = font.as_scaled(PxScale::from(40.0));
        let (w, row) = (1200usize, 80usize);
        let h = row * lines.len() + 80;
        let mut g = vec![255u8; w * h];
        for (i, line) in lines.iter().enumerate() {
            let mut x = 40.0f32;
            let base = (60 + i * row) as f32;
            for ch in line.chars() {
                let id = scaled.glyph_id(ch);
                let glyph = id.with_scale_and_position(PxScale::from(40.0), ab_glyph::point(x, base));
                x += scaled.h_advance(id);
                if let Some(o) = font.outline_glyph(glyph) {
                    let b = o.px_bounds();
                    o.draw(|gx, gy, c| {
                        let (px, py) = (b.min.x as i64 + gx as i64, b.min.y as i64 + gy as i64);
                        if px >= 0 && py >= 0 && (px as usize) < w && (py as usize) < h {
                            let p = &mut g[py as usize * w + px as usize];
                            *p = (*p).min((255.0 * (1.0 - c)) as u8);
                        }
                    });
                }
            }
        }
        (w, h, g)
    }

    fn ocr_available() -> bool {
        windows::Media::Ocr::OcrEngine::TryCreateFromUserProfileLanguages().is_ok()
    }

    #[test]
    fn text_in_a_screenshot_is_read_on_this_computer() {
        if !ocr_available() {
            println!("SKIPPED: this Windows has no text recognition language installed");
            return;
        }
        let (w, h, g) = picture(&["Harbor Financial: unusual", "activity, call 555-0100"]);
        let text = read_grey(w, h, &g).unwrap();
        assert!(text.contains("Harbor Financial"), "{text}");
        assert!(text.contains("555-0100"), "{text}");
        let lines = text.lines().count();
        println!("read {lines} lines");
        let (w, h, g) = picture(&[]);
        assert_eq!(read_grey(w, h, &g).unwrap(), "");
    }

    #[test]
    fn grey_conversion_and_bad_sizes() {
        assert_eq!(grey_of_rgba(2, 1, &[255, 255, 255, 255, 0, 0, 0, 255]), vec![255, 0]);
        assert!(read_grey(0, 0, &[]).is_err());
        assert!(read_grey(10, 10, &[0; 5]).is_err());
    }
}
