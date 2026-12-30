fn main() {
  // Find the shared OpenConnect library when running from the build directory.
  // Packaging replaces this with the copy inside the app bundle.
  #[cfg(target_os = "macos")]
  println!(
    "cargo:rustc-link-arg=-Wl,-rpath,{}",
    std::env::var("DEP_OPENCONNECT_LIB_DIR").expect("OpenConnect exports its build library directory")
  );
}
