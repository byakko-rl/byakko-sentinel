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

    if args.get(1).map(String::as_str) == Some("--privileged-probe-file") {
        if args.len() < 4 {
            eprintln!("Usage: --privileged-probe-file <modules_csv> <output_path>");
            std::process::exit(2);
        }
        let modules_csv = &args[2];
        // Rejoin trailing tokens if an external launcher split an unquoted path containing spaces.
        let output_path = if args.len() == 4 {
            args[3].clone()
        } else {
            args[3..].join(" ")
        };
        match byakko_sentinel_lib::engine::privileged::run_privileged_probe_cli(modules_csv) {
            Ok(json_output) => {
                if let Err(err) = std::fs::write(&output_path, json_output) {
                    eprintln!("Failed to write privileged probe output to '{output_path}': {err}");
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
