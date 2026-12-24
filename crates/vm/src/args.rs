//! The arguments, as CONTRACT.md has them: pairs, and an unknown one is an error.

use std::collections::HashMap;
use std::path::PathBuf;

pub struct Args {
    pub dir: PathBuf,
    pub kernel: PathBuf,
    pub root: PathBuf,
    pub work: PathBuf,
    pub bundle: Option<PathBuf>,
    pub cmdline: String,
    pub cpus: u8,
    pub mem_mib: u32,
}

impl Args {
    pub fn parse(args: impl Iterator<Item = String>) -> Result<Args, String> {
        let mut given = HashMap::new();
        let mut args = args;
        while let Some(name) = args.next() {
            let value = args.next().ok_or_else(|| format!("{name}: no value"))?;
            if given.insert(name.clone(), value).is_some() {
                return Err(format!("{name}: given twice"));
            }
        }
        let mut need = |name: &str| given.remove(name).ok_or_else(|| format!("{name} is needed"));
        let a = Args {
            dir: need("--dir")?.into(),
            kernel: need("--kernel")?.into(),
            root: need("--root")?.into(),
            work: need("--work")?.into(),
            cmdline: need("--cmdline")?,
            cpus: need("--cpus")?.parse().map_err(|e| format!("--cpus: {e}"))?,
            mem_mib: need("--mem")?.parse().map_err(|e| format!("--mem: {e}"))?,
            bundle: need("--bundle").ok().map(Into::into),
        };
        match given.keys().next() {
            Some(unknown) => Err(format!("{unknown}: unknown")),
            None => Ok(a),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Args, String> {
        Args::parse(line.split(' ').map(str::to_string))
    }

    #[test]
    fn every_argument_is_known_and_given_once() {
        let whole = "--dir /d --kernel /k --root /r --work /w --cmdline quiet --cpus 2 --mem 512";
        let a = parse(whole).unwrap();
        assert_eq!((a.cpus, a.mem_mib, a.bundle), (2, 512, None));
        assert_eq!(parse(&format!("{whole} --bundle /b")).unwrap().bundle, Some("/b".into()));
        for bad in [format!("{whole} --mem 1"), format!("{whole} --profile /p"), format!("{whole} --bundle"), "--dir /d".into(), whole.replace("512", "much")] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
