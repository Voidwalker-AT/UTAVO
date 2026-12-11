fn main() {
    tauri_build::build();
    #[cfg(target_os = "windows")]
    if let Ok(out_dir) = std::env::var("OUT_DIR") {
        let out_path = std::path::Path::new(&out_dir);
        let res_lib = out_path.join("libresource.a");
        if res_lib.is_file() {
            println!("cargo:rustc-link-arg={}", res_lib.display());
        }
        if let Some(build_dir) = out_path.parent().and_then(|p| p.parent()) {
            if let Some(profile_dir) = build_dir.parent() {
                if let Ok(entries) = std::fs::read_dir(build_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        if name.to_string_lossy().starts_with("webview2-com-sys-") {
                            let dll = entry.path().join("out").join("x64").join("WebView2Loader.dll");
                            if dll.is_file() {
                                let _ = std::fs::copy(&dll, profile_dir.join("WebView2Loader.dll"));
                                let deps_dir = profile_dir.join("deps");
                                if deps_dir.is_dir() {
                                    let _ = std::fs::copy(&dll, deps_dir.join("WebView2Loader.dll"));
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}
