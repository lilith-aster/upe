//! Compiles `po/*.po` into gettext catalogs under `$OUT_DIR/locale` so debug
//! builds run translated without installing anything. Release builds look up
//! catalogs in the compile-time `UPE_GUI_LOCALEDIR` (default
//! `/usr/share/locale`); packaging compiles and installs them there.

use std::path::{Path, PathBuf};
use std::process::Command;

const DOMAIN: &str = "upe-gui";

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let po = manifest.join("po");
    println!("cargo:rerun-if-changed=po");
    println!("cargo:rerun-if-env-changed=UPE_GUI_LOCALEDIR");

    let linguas = std::fs::read_to_string(po.join("LINGUAS")).expect("reading po/LINGUAS");
    for lang in linguas
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        compile(&po.join(format!("{lang}.po")), &out, lang);
    }
    println!(
        "cargo:rustc-env=UPE_GUI_BUILD_LOCALEDIR={}",
        out.join("locale").display()
    );
}

fn compile(source: &Path, out: &Path, lang: &str) {
    let dir = out.join("locale").join(lang).join("LC_MESSAGES");
    std::fs::create_dir_all(&dir).unwrap();
    let status = Command::new("msgfmt")
        .arg("--check")
        .arg("-o")
        .arg(dir.join(format!("{DOMAIN}.mo")))
        .arg(source)
        .status()
        .expect("running msgfmt (install gettext)");
    assert!(status.success(), "msgfmt rejected {}", source.display());
}
