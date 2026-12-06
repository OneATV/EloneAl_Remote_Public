fn main(){
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("macos"){
        println!("cargo:rerun-if-changed=src/macos_capture.m");
        cc::Build::new().file("src/macos_capture.m").flag("-fobjc-arc").flag("-fblocks").compile("er_macos_capture");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
        println!("cargo:rustc-link-lib=framework=ApplicationServices");
    }
}
