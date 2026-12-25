#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--privileged-probe" {
        match byakko_sentinel_lib::engine::privileged::run_privileged_probe_cli(&args[2]) {
            Ok(json_output) => {
                println!("{json_output}");
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
    }

    if args.len() == 4 && args[1] == "--privileged-probe-file" {
        match byakko_sentinel_lib::engine::privileged::run_privileged_probe_cli(&args[2]) {
            Ok(json_output) => {
                if let Err(err) = std::fs::write(&args[3], json_output) {
                    eprintln!("Failed to write privileged probe output: {err}");
                    std::process::exit(1);
                }
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
    }

    byakko_sentinel_lib::run();
}
