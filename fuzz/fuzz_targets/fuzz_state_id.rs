//! A run file's id by its place, its name, and the settings fixed at format, whatever their
//! bytes.
//!
//! Eight bytes are an id: refused, or packed back to themselves from their boundary, job and
//! index. The input as text is a file's name: a name read is the id's own spelling. The input
//! as recorded settings is refused or read, and settings read are their own encoding and equal
//! to themselves field by field.

#![no_main]
#![forbid(unsafe_code)]

use zr_state::format::{FileId, Settings};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Some(raw) = data.first_chunk::<8>() {
        let raw = u64::from_le_bytes(*raw);
        match FileId::from_u64(raw) {
            Ok(id) => {
                assert_eq!(id.get(), raw);
                assert_eq!(
                    FileId::new(id.boundary(), id.job(), id.index()).unwrap(),
                    id
                );
                assert_eq!(FileId::parse_file_name(&id.file_name()), Some(id));
            }
            Err(_) => assert!(raw >> 20 == 0),
        }
        let b = raw >> 20;
        let j = (raw >> 8) as u32 & 0x3ff;
        let i = raw as u32 & 0x1fff;
        if let Ok(id) = FileId::new(b, j, i) {
            assert_eq!((id.boundary(), id.job(), id.index()), (b, j, i));
        } else {
            assert!(b == 0 || j > 255 || i > 4095);
        }
    }
    if let Ok(name) = std::str::from_utf8(data)
        && let Some(id) = FileId::parse_file_name(name)
    {
        assert_eq!(id.file_name(), name);
    }
    if let Ok((settings, used)) = Settings::decode(data) {
        let mut again = Vec::new();
        settings.encode(&mut again);
        assert_eq!(again, data[..used]);
        settings.validate().unwrap();
        settings.compare(&settings).unwrap();
        let _ = settings.compare(&Settings::default());
    }
});
