//! `rl`: the Results Log command line.

use rl_qr::render;
use rl_verify::schema::Schemas;
use rl_verify::{PdfFacts, RegistrySnapshot, Status, Trust};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
usage:
  rl verify [--data DIR] [--trust FILE] [--registry FILE] [--schemas FILE] [--json]
            [--online | --online-url URL] INPUT
      Check a document offline, or with --online also against the log's latest state
      (later corrections and withdrawals), at the log's url in the trust policy or URL.
      INPUT is the scanned text (RL1:...), a text file, a PNG or JPEG image of the QR code,
      a PDF with the code embedded, or - for standard input. DIR (default .) holds
      trust.toml, registry.snapshot and schemas.json. Exit status: 0 valid, 1 not valid,
      2 key compromised, 3 needs an online check, 4 usage or setup error, 5 superseded by
      a correction, 6 withdrawn.
  rl qr INPUT OUT.svg|OUT.png [--size-mm N]
      Draw the QR code for a payload (as text, a text file or -).
  rl registry-snapshot URL --trust FILE OUT
      Download the registry log (file://DIR or https://...) into a snapshot for offline use,
      checked against the trust policy.
  rl demo DIR
      Write a complete demo: trust policy, registry snapshot, schemas, and printable
      documents (HTML and SVG) in every state, for trying the verifiers.";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))
}

fn write(path: &Path, data: impl AsRef<[u8]>) -> Result<(), String> {
    std::fs::write(path, data).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Decodes every QR code in an image.
fn scan_image(data: &[u8]) -> Result<Vec<String>, String> {
    let img = image::load_from_memory(data)
        .map_err(|e| format!("reading image: {e}"))?
        .to_luma8();
    let (w, h) = (img.width() as usize, img.height() as usize);
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        img.get_pixel(x as u32, y as u32)[0]
    });
    let found: Vec<String> = prepared
        .detect_grids()
        .iter()
        .filter_map(|g| g.decode().ok().map(|d| d.1))
        .collect();
    if found.is_empty() {
        return Err("no readable QR code in the image (try a sharper, straighter photo, or the code's text)".into());
    }
    Ok(found)
}

/// The payload text from an argument: the text itself, `-`, a text file or an image.
fn input_text(arg: &str) -> Result<String, String> {
    input(arg).map(|i| i.0)
}

/// Like [`input_text`], also accepting a PDF with an embedded code (§14.3), whose own checks
/// are returned too.
fn input(arg: &str) -> Result<(String, Option<PdfFacts>), String> {
    if arg.starts_with(rl_qr::PREFIX) {
        return Ok((arg.to_string(), None));
    }
    let data = if arg == "-" {
        let mut v = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut v).map_err(|e| e.to_string())?;
        v
    } else {
        read(Path::new(arg))?
    };
    if data.starts_with(b"%PDF") {
        let e = rl_pdf::inspect(&data)
            .map_err(|e| e.to_string())?
            .ok_or("this PDF has no Results Log code attached: scan the printed code instead")?;
        let text = format!("{}{}", rl_qr::PREFIX, rl_qr::base45::encode(&e.payload));
        let facts = PdfFacts {
            intact: e.intact,
            original_sha256: e.original_sha256,
        };
        return Ok((text, Some(facts)));
    }
    let is_image = data.starts_with(b"\x89PNG") || data.starts_with(&[0xff, 0xd8]);
    if is_image {
        let codes = scan_image(&data)?;
        let text = codes
            .iter()
            .find(|c| c.starts_with(rl_qr::PREFIX))
            .unwrap_or(&codes[0])
            .clone();
        return Ok((text, None));
    }
    String::from_utf8(data)
        .map(|s| (s.trim().to_string(), None))
        .map_err(|_| "input is not text, a PDF or a PNG/JPEG image".into())
}

struct Args {
    positional: Vec<String>,
    opts: Vec<(String, String)>,
    flags: Vec<String>,
}

fn parse_args(args: &[String], with_value: &[&str]) -> Result<Args, String> {
    let mut a = Args {
        positional: vec![],
        opts: vec![],
        flags: vec![],
    };
    let mut it = args.iter();
    while let Some(x) = it.next() {
        if x.starts_with("--") {
            if with_value.contains(&x.as_str()) {
                let v = it.next().ok_or(format!("{x} needs a value"))?;
                a.opts.push((x.clone(), v.clone()));
            } else {
                a.flags.push(x.clone());
            }
        } else {
            a.positional.push(x.clone());
        }
    }
    Ok(a)
}

impl Args {
    fn opt(&self, name: &str) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|o| o.0 == name)
            .map(|o| o.1.as_str())
    }
}

async fn verify(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(
        args,
        &[
            "--data",
            "--trust",
            "--registry",
            "--schemas",
            "--online-url",
        ],
    )?;
    let [input] = a.positional.as_slice() else {
        return Err("verify takes one INPUT".into());
    };
    let dir = PathBuf::from(a.opt("--data").unwrap_or("."));
    let path = |opt: &str, name: &str| a.opt(opt).map_or_else(|| dir.join(name), PathBuf::from);
    let trust_path = path("--trust", "trust.toml");
    let trust_text =
        String::from_utf8(read(&trust_path)?).map_err(|_| "trust policy is not UTF-8")?;
    let mut trust =
        Trust::from_toml(&trust_text).map_err(|e| format!("{}: {e}", trust_path.display()))?;
    let reg_path = path("--registry", "registry.snapshot");
    let registry = RegistrySnapshot::load(&trust, &read(&reg_path)?)
        .map_err(|e| format!("{}: {e}", reg_path.display()))?;
    let schemas_path = path("--schemas", "schemas.json");
    let schemas = match std::fs::read_to_string(&schemas_path) {
        Ok(s) => {
            Some(Schemas::from_bundle(&s).map_err(|e| format!("{}: {e}", schemas_path.display()))?)
        }
        Err(_) if a.opt("--schemas").is_none() => None,
        Err(e) => return Err(format!("reading {}: {e}", schemas_path.display())),
    };
    let (text, pdf) = self::input(input)?;
    let online = a.flags.iter().any(|f| f == "--online") || a.opt("--online-url").is_some();
    if let Some(u) = a.opt("--online-url") {
        let u = u.trim_end_matches('/').to_string();
        trust.urls = trust
            .logs
            .iter()
            .map(|l| (l.origin.clone(), u.clone()))
            .collect();
    }
    let mut report = if online {
        let answer = match rl_verify::online_url(&text, &trust) {
            None if rl_qr::Payload::from_text(&text).is_err() => Err("unreadable code".to_string()),
            None => Err("the trust policy gives no url for this log; use --online-url".to_string()),
            Some(url) => fetch_online(&url, trust_path.parent().unwrap_or(Path::new(".")))
                .await
                .and_then(|j| rl_verify::OnlineStatus::from_json(&j)),
        };
        rl_verify::verify_online(
            &text,
            &trust,
            &registry,
            now(),
            answer.as_ref().map_err(String::as_str),
        )
    } else {
        rl_verify::verify(&text, &trust, &registry, now())
    };
    if let Some(f) = &pdf {
        report.check_pdf(f, schemas.as_ref());
    }
    if a.flags.iter().any(|f| f == "--json") {
        println!("{:#}", report.to_json(schemas.as_ref()));
    } else {
        println!("{}\n", report.headline());
        println!("{}\n", report.message());
        if let Some(d) = &report.details {
            if report.status == Status::Invalid {
                println!("What the code claims (NOT verified):");
            }
            println!("  {:<14} {}", "Issuer", d.issuer_name());
            if let Some(i) = &d.issuer {
                println!("  {:<14} {}, {}", "", i.domain, i.country);
            }
            for (label, value) in d.labelled_claims(schemas.as_ref()) {
                println!("  {label:<14} {value}");
            }
            println!(
                "  {:<14} {}",
                "Log entry",
                format_args!(
                    "{} in {}",
                    d.index,
                    d.log.as_deref().unwrap_or("an unknown log")
                )
            );
        }
        if let Some(o) = &report.online
            && !o.supersessions.is_empty()
        {
            println!("\nLater entries for this document:");
            for s in &o.supersessions {
                let what = if s.kind == rl_entry::Kind::Revocation {
                    "withdrawal"
                } else {
                    "correction"
                };
                let check = match s.check {
                    rl_verify::SupersessionCheck::Verified => "verified".to_string(),
                    rl_verify::SupersessionCheck::KeyCompromised { .. } => {
                        "signed with a compromised key".to_string()
                    }
                    rl_verify::SupersessionCheck::Unverified(p) => format!("not verified: {p}"),
                };
                println!(
                    "  {:<14} {what} issued {} ({check})",
                    format!("entry {}", s.index),
                    &rl_verify::fmt_time(s.issued_at)[..10]
                );
            }
        }
        if let Some(t) = report.registry_as_of {
            println!("\nRegistry copy as of {}.", rl_verify::fmt_time(t));
        }
    }
    Ok(ExitCode::from(match report.status {
        Status::Valid | Status::ValidOffline => 0,
        Status::Invalid => 1,
        Status::KeyCompromised { .. } => 2,
        Status::NeedsOnline => 3,
        Status::Superseded { .. } => 5,
        Status::Withdrawn { .. } => 6,
    }))
}

/// Fetches the log's online answer. A URL that is not http(s) is a file path relative to the
/// trust policy's directory (as in the demo), with any query string ignored.
async fn fetch_online(url: &str, base: &Path) -> Result<String, String> {
    if url.starts_with("http://") || url.starts_with("https://") {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| e.to_string())?;
        let r = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("{url}: {e}"))?;
        let status = r.status();
        let body = r.text().await.map_err(|e| format!("{url}: {e}"))?;
        if !status.is_success() {
            return Err(format!("{url}: HTTP {status}"));
        }
        return Ok(body);
    }
    let path = url.split('?').next().unwrap_or(url);
    let p = base.join(path.strip_prefix("file://").unwrap_or(path));
    std::fs::read_to_string(&p).map_err(|e| format!("reading {}: {e}", p.display()))
}

fn png(text: &str, scale: usize) -> Result<Vec<u8>, String> {
    let m = render::matrix(text)?;
    let (side, px) = render::greyscale(&m, scale);
    let img = image::GrayImage::from_raw(side as u32, side as u32, px).expect("size");
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png)
        .map_err(|e| e.to_string())?;
    Ok(out.into_inner())
}

/// A demo document as a PDF with the code embedded (the claims as printed, labelled from the
/// demo schema).
fn demo_pdf(text: &str) -> Result<Vec<u8>, String> {
    let p = rl_qr::Payload::from_text(text).map_err(|e| e.to_string())?;
    let schema: rl_verify::schema::Schema =
        serde_json::from_str(rl_verify::demo::SCHEMA).map_err(|e| e.to_string())?;
    let rows: Vec<(String, String)> = schema
        .order()
        .into_iter()
        .filter_map(|k| {
            let v = match p.claims.get(k)? {
                rl_entry::Claim::Text(t) => t,
                rl_entry::Claim::Uint(n) => n.to_string(),
                rl_entry::Claim::Bytes(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
            };
            Some((rl_verify::schema::label(&schema.field(k)?.name), v))
        })
        .collect();
    let original = rl_pdf::simple_document(&rl_pdf::SimpleDocument {
        heading: "Lagoon City University (demo)",
        subheading: "Degree result",
        rows: &rows,
        note: "DEMO DOCUMENT: the keys behind it are public. Scan the code below to check it.",
    });
    rl_pdf::embed(
        &original,
        &p.to_bytes(),
        &rl_pdf::Stamp::default_for_simple("Check with: rl verify --data DIR this.pdf"),
    )
    .map_err(|e| e.to_string())
}

fn qr(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(args, &["--size-mm"])?;
    let [input, out] = a.positional.as_slice() else {
        return Err("qr takes INPUT and OUT".into());
    };
    let text = input_text(input)?;
    rl_qr::Payload::from_text(&text).map_err(|e| format!("not a valid payload: {e}"))?;
    let out = Path::new(out);
    let size: f32 = a
        .opt("--size-mm")
        .map_or(Ok(45.0), str::parse)
        .map_err(|_| "--size-mm must be a number")?;
    if out
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("png"))
    {
        write(out, png(&text, 8)?)?;
    } else {
        write(out, render::svg(&text, size)?)?;
    }
    let m = render::matrix(&text)?;
    eprintln!(
        "QR version {} ({}×{} modules), {} characters",
        m.version,
        m.width,
        m.width,
        text.len()
    );
    Ok(ExitCode::SUCCESS)
}

async fn fetch(base: &str, path: &str) -> Result<Option<Vec<u8>>, String> {
    if let Some(dir) = base.strip_prefix("file://") {
        let p = Path::new(dir).join(path);
        return match std::fs::read(&p) {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("reading {}: {e}", p.display())),
        };
    }
    let url = format!("{}/{path}", base.trim_end_matches('/'));
    let r = reqwest::get(&url)
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    match r.status().as_u16() {
        200 => Ok(Some(
            r.bytes().await.map_err(|e| format!("{url}: {e}"))?.to_vec(),
        )),
        404 => Ok(None),
        s => Err(format!("{url}: HTTP {s}")),
    }
}

async fn registry_snapshot(args: &[String]) -> Result<ExitCode, String> {
    let a = parse_args(args, &["--trust"])?;
    let [url, out] = a.positional.as_slice() else {
        return Err("registry-snapshot takes URL and OUT".into());
    };
    let trust_path = a.opt("--trust").ok_or("--trust is required")?;
    let trust = Trust::from_toml(
        &String::from_utf8(read(Path::new(trust_path))?)
            .map_err(|_| "trust policy is not UTF-8")?,
    )?;
    let cp = fetch(url, "checkpoint")
        .await?
        .ok_or("no checkpoint published")?;
    let cp = String::from_utf8(cp).map_err(|_| "checkpoint is not UTF-8")?;
    // The size, to know which bundles to fetch; the snapshot is checked as a whole below.
    let size: u64 = cp
        .lines()
        .nth(1)
        .and_then(|l| l.parse().ok())
        .ok_or("cannot read the checkpoint's size")?;
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let width = 256u64;
    for n in 0..size.div_ceil(width) {
        let t = rl_tiles::tile_at(0, n, size).expect("bundle within size");
        let (data, want) = match fetch(url, &t.entries_path()).await? {
            Some(d) => (d, t.width as usize),
            None => {
                // A partial bundle may have been replaced by a wider one.
                let full = rl_tiles::Tile {
                    width: width as u16,
                    ..t
                };
                let d = fetch(url, &full.entries_path())
                    .await?
                    .ok_or_else(|| format!("missing {}", t.entries_path()))?;
                (d, t.width as usize)
            }
        };
        let mut rest = &data[..];
        let mut got = 0;
        while got < want && rest.len() >= 2 {
            let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let e = rest.get(2..2 + len).ok_or("truncated entry bundle")?;
            entries.push(e.to_vec());
            rest = &rest[2 + len..];
            got += 1;
        }
        if got < want {
            return Err(format!("entry bundle {} is short", t.entries_path()));
        }
    }
    let snap = RegistrySnapshot::encode(&cp, &entries)?;
    let loaded = RegistrySnapshot::load(&trust, &snap)?;
    write(Path::new(out), &snap)?;
    eprintln!(
        "registry snapshot: {} entries, {} issuers{}",
        loaded.size(),
        loaded.registry().issuers().count(),
        loaded.as_of().map_or(String::new(), |t| format!(
            ", as of {}",
            rl_verify::fmt_time(t)
        ))
    );
    Ok(ExitCode::SUCCESS)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn demo(args: &[String]) -> Result<ExitCode, String> {
    let [dir] = args else {
        return Err("demo takes DIR".into());
    };
    let dir = Path::new(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let d = rl_verify::demo::build();
    write(&dir.join("trust.toml"), &d.trust_toml)?;
    write(&dir.join("registry.snapshot"), &d.registry_snapshot)?;
    write(
        &dir.join("schemas.json"),
        serde_json::to_string_pretty(&d.schemas).expect("json"),
    )?;
    // The log's online answers, where the demo trust policy's `url = "online"` points.
    let online = dir.join("online").join("v1").join("supersessions");
    std::fs::create_dir_all(&online).map_err(|e| format!("creating {}: {e}", online.display()))?;
    for (i, j) in &d.online {
        write(&online.join(i.to_string()), j)?;
    }
    let mut index = String::from(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>Results Log demo documents</title>\
         <style>body{font-family:system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;line-height:1.5}</style>\
         <h1>Results Log demo documents</h1><p>Print these (or show them on another screen) and scan them with the verifier. \
         The keys behind them are public: they are for testing only.</p><ul>",
    );
    for doc in &d.documents {
        let svg = render::svg(&doc.text, 45.0)?;
        write(&dir.join(format!("{}.txt", doc.name)), &doc.text)?;
        write(&dir.join(format!("{}.svg", doc.name)), &svg)?;
        write(&dir.join(format!("{}.png", doc.name)), png(&doc.text, 6)?)?;
        write(&dir.join(format!("{}.pdf", doc.name)), demo_pdf(&doc.text)?)?;
        let rows: String = doc
            .printed
            .iter()
            .map(|(l, v)| {
                format!(
                    "<tr><th>{}</th><td>{}</td></tr>",
                    html_escape(l),
                    html_escape(v)
                )
            })
            .collect();
        let page = format!(
            "<!doctype html><meta charset=utf-8><title>{name}</title>\
<style>@page{{size:A4;margin:18mm}}body{{font-family:Georgia,serif;max-width:170mm;margin:0 auto}}\
h1{{font-size:20pt;margin:0}}h2{{font-weight:normal;font-size:13pt;margin:.2em 0 1.5em}}\
table{{border-collapse:collapse;font-size:12pt}}th{{text-align:left;font-weight:normal;color:#555;padding:.35em 2em .35em 0}}\
.foot{{display:flex;gap:8mm;align-items:center;margin-top:14mm}}.foot p{{font:10pt system-ui,sans-serif;color:#444}}\
.demo{{font:bold 10pt system-ui,sans-serif;color:#b00;border:1px solid #b00;display:inline-block;padding:.2em .6em;margin-bottom:8mm}}</style>\
<div class=demo>DEMO DOCUMENT: NOT A REAL RESULT</div>\
<h1>Lagoon City University (demo)</h1><h2>Statement of Result</h2><table>{rows}</table>\
<div class=foot>{svg}<p>Scan this code with the Results Log verifier to check this document offline.<br>\
Demo case: {desc}</p></div>",
            name = doc.name,
            desc = html_escape(doc.description),
        );
        write(&dir.join(format!("{}.html", doc.name)), page)?;
        index += &format!(
            "<li><a href=\"{n}.html\">{n}</a>: {} <em>(expected: {}; online: {})</em></li>",
            html_escape(doc.description),
            doc.expect,
            doc.expect_online,
            n = doc.name
        );
    }
    index += "</ul>";
    write(&dir.join("index.html"), index)?;
    eprintln!(
        "wrote the demo to {}: trust.toml, registry.snapshot, schemas.json and {} documents (open index.html)",
        dir.display(),
        d.documents.len()
    );
    Ok(ExitCode::SUCCESS)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("verify") => verify(&args[1..]).await,
        Some("qr") => qr(&args[1..]),
        Some("registry-snapshot") => registry_snapshot(&args[1..]).await,
        Some("demo") => demo(&args[1..]),
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(4)
        }
    }
}
