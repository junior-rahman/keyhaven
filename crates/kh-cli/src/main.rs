#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = std::io::stdout();
    if let Err(err) = kh_cli::run_with_args(&args, None, &mut stdout).await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
