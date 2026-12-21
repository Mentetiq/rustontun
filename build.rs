fn main() {
    println!("cargo:rerun-if-changed=res/app.rc");
    println!("cargo:rerun-if-changed=assets/app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Icon + version info for the GUI executable. Non-fatal if rc.exe is unavailable.
        let _ = embed_resource::compile_for("res/app.rc", ["RustonTun"], embed_resource::NONE)
            .manifest_optional();
    }
}
