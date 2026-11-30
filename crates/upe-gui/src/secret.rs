//! Secret extraction from a `GtkPasswordEntry`.
//!
//! `GtkPasswordEntry` stores its text in a `GtkPasswordEntryBuffer`, which GTK
//! allocates from non-pageable secure memory and wipes when freed.
//! `Editable::text()` would copy the secret into an ordinary, unzeroized
//! `GString`, so the bytes are read straight from the buffer into a
//! `Zeroizing` vector instead, and the buffer is cleared afterwards.

use anyhow::{Result, ensure};
use gtk::glib::translate::ToGlibPtr;
use gtk::prelude::*;
use upe_ipc::protocol::{MAX_SECRET, Secret};
use zeroize::Zeroizing;

fn buffer(entry: &gtk::PasswordEntry) -> Option<gtk::EntryBuffer> {
    entry
        .delegate()
        .and_then(|delegate| delegate.downcast::<gtk::Text>().ok())
        .map(|text| text.buffer())
}

/// Number of bytes currently typed, without copying them.
pub fn len(entry: &gtk::PasswordEntry) -> usize {
    buffer(entry).map_or(0, |buffer| buffer.bytes())
}

pub fn take(entry: &gtk::PasswordEntry) -> Result<Secret> {
    let buffer = buffer(entry).ok_or_else(|| anyhow::anyhow!("password buffer missing"))?;
    let bytes = {
        // SAFETY: gtk_entry_buffer_get_text returns a NUL-terminated pointer
        // owned by the buffer that stays valid until the buffer is modified;
        // the buffer is not touched until the bytes are copied below.
        let ptr = unsafe { gtk::ffi::gtk_entry_buffer_get_text(buffer.to_glib_none().0) };
        let len = buffer.bytes();
        ensure!(len <= MAX_SECRET, "secret exceeds {MAX_SECRET} bytes");
        let mut bytes = Zeroizing::new(Vec::with_capacity(len));
        if !ptr.is_null() && len > 0 {
            // SAFETY: the buffer holds `len` bytes at `ptr`.
            bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) });
        }
        bytes
    };
    clear(entry);
    Secret::new(bytes)
}

pub fn clear(entry: &gtk::PasswordEntry) {
    if let Some(buffer) = buffer(entry) {
        buffer.delete_text(0, None);
    }
}
