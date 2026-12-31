// Standalone live test: fetch amazon.com and reddit.com through the browser.
// Run with: cd /home/bross/projects/webslither && bazel run //agent:live_test_bin
// or: cargo run --bin live_test_amazon_reddit --manifest-path Cargo.toml

fn main() {
    let status = std::process::Command::new("bazel")
        .args(&["run", "--", "//agent:live_test_bin"])
        .current_dir("/home/bross/projects/webslither")
        .status()
        .expect("failed to execute bazel");
    std::process::exit(status.code().unwrap_or(1));
}
