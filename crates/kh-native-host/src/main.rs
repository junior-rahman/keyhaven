use kh_native_host::{NativeHostConfig, run_native_host, verify_browser_parent};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(err) = verify_browser_parent() {
        eprintln!("kh-native-host refused to start: {err}");
        std::process::exit(1);
    }
    let cfg = match NativeHostConfig::resolve_default() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("kh-native-host config error: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = run_native_host(tokio::io::stdin(), tokio::io::stdout(), cfg).await {
        eprintln!("kh-native-host i/o error: {err}");
        std::process::exit(1);
    }
}
