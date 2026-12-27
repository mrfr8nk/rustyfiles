//! `safe` — command-line access to a Safe vault file.
//!
//! ```sh
//! safe create -p PASSWORD -o vault.rfs file1 file2 dir
//! safe open    -p PASSWORD -o vault.rfs            # list contents
//! safe get     -p PASSWORD -o vault.rfs -n name    # print one file
//! safe export  -p PASSWORD -o vault.rfs -d outdir  # unpack everything
//! ```

use std::fs;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() < 2 {
        eprintln!("usage:\n  safe create -p PASSWORD -o OUT file...\n  safe open -p PASSWORD -o VAULT\n  safe get -p PASSWORD -o VAULT -n NAME\n  safe export -p PASSWORD -o VAULT -d DIR");
        return Ok(());
    }
    let cmd = args[1].as_str();

    let mut password: Option<String> = None;
    let mut out: Option<String> = None;
    let mut name: Option<String> = None;
    let mut dest: Option<String> = None;
    let mut files: Vec<String> = Vec::new();

    let mut i = 2;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-p" => {
                i += 1;
                password = Some(args[i].clone());
            }
            "-o" => {
                i += 1;
                out = Some(args[i].clone());
            }
            "-n" => {
                i += 1;
                name = Some(args[i].clone());
            }
            "-d" => {
                i += 1;
                dest = Some(args[i].clone());
            }
            _ => files.push(a.clone()),
        }
        i += 1;
    }

    let password = password
        .ok_or("missing -p PASSWORD")?;

    match cmd {
        "create" => {
            if files.is_empty() {
                anyhow::bail!("no files given");
            }
            let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
            let base = Path::new(".").to_path_buf();
            for f in &files {
                let p = base.join(f);
                collect(&p, &f.clone(), &mut entries)?;
            }
            let sealed = rf_safe::create(&entries, &password)
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let out = out.ok_or("missing -o OUT")?;
            fs::write(&out, sealed.to_vec())?;
            println!("wrote {out}: {} file(s), {} bytes", entries.len(), sealed.to_vec().len());
        }
        "open" => {
            let out = out.ok_or("missing -o VAULT")?;
            let bytes = fs::read(&out)?;
            let open = rf_safe::open(&bytes, &password).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            for e in open.entries() {
                println!("{:>12}  {}", e.size, e.name);
            }
            println!("{} file(s) in {out}", open.entries().len());
        }
        "get" => {
            let out = out.ok_or("missing -o VAULT")?;
            let name = name.ok_or("missing -n NAME")?;
            let bytes = fs::read(&out)?;
            let open = rf_safe::open(&bytes, &password).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let data = open.get(&name).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            std::io::Write::write_all(&mut std::io::stdout(), &data)?;
        }
        "export" => {
            let out = out.ok_or("missing -o VAULT")?;
            let dest = dest.ok_or("missing -d DIR")?;
            fs::create_dir_all(&dest)?;
            let bytes = fs::read(&out)?;
            let open = rf_safe::open(&bytes, &password).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let n = rf_safe::export(&open, Path::new(&dest)).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!("exported {n} file(s) to {dest}");
        }
        other => anyhow::bail!("unknown command '{other}'"),
    }
    Ok(())
}

fn collect(
    p: &Path,
    rel: &str,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    if p.is_dir() {
        for entry in fs::read_dir(p)? {
            let e = entry?;
            let rel = format!(
                "{}{}",
                rel,
                e.file_name().to_string_lossy()
            );
            collect(&e.path(), &rel, out)?;
        }
        return Ok(());
    }
    let mut buf = Vec::new();
    fs::File::open(p)?.read_to_end(&mut buf)?;
    out.push((rel.to_string(), buf));
    Ok(())
}
