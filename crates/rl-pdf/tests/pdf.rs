use lopdf::{Document, Object};
use rl_pdf::{SimpleDocument, Stamp, embed, inspect, sha256, simple_document};

fn original() -> Vec<u8> {
    let rows = vec![
        ("Name".to_string(), "Tolúwalọpẹ́ Adébáyọ̀".to_string()),
        ("Programme".to_string(), "BSc Computer Science".to_string()),
        ("Class".to_string(), "First class (4.62)".to_string()),
    ];
    simple_document(&SimpleDocument {
        heading: "Lagoon City University",
        subheading: "Degree result",
        rows: &rows,
        note: "Scan the code to check this document.",
    })
}

fn payload() -> Vec<u8> {
    (0..400u32).map(|i| (i * 37 % 251) as u8).collect()
}

/// Redraws the QR modules from the stamp's content stream (`x y w 1 re` runs).
fn drawn_modules(pdf: &[u8]) -> (usize, Vec<bool>) {
    let doc = Document::load_mem(pdf).unwrap();
    let page = *doc.get_pages().get(&1).unwrap();
    let ids = doc.get_page_contents(page);
    let Object::Stream(s) = doc.get_object(*ids.last().unwrap()).unwrap() else {
        panic!("stamp is not a stream")
    };
    let text = String::from_utf8(s.content.clone()).unwrap();
    let mut n = 0;
    let mut runs = Vec::new();
    for line in text.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() == 10 && p[1] == "g" && p[6] == "re" {
            n = p[4].parse().unwrap(); // the white background: `1 g 0 0 n n re f 0 g`
        } else if p.len() == 5 && p[4] == "re" && p[3] == "1" {
            let v: Vec<usize> = p[..3].iter().map(|x| x.parse().unwrap()).collect();
            runs.push((v[0], v[1], v[2]));
        }
    }
    let w = n - 8;
    let mut m = vec![false; w * w];
    for (x, y, len) in runs {
        let row = n - 5 - y;
        for col in x - 4..x - 4 + len {
            m[row * w + col] = true;
        }
    }
    (w, m)
}

fn rfind(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .rposition(|w| w == needle)
        .unwrap()
}

fn check_roundtrip(orig: &[u8]) {
    let stamp = Stamp::default_for_simple("Verify at https://verify.example.org");
    let out = embed(orig, &payload(), &stamp).unwrap();
    assert_eq!(
        &out[..orig.len()],
        orig,
        "original bytes are kept as a prefix"
    );
    assert_eq!(
        embed(orig, &payload(), &stamp).unwrap(),
        out,
        "deterministic"
    );

    // A conforming reader sees one page with our attachment.
    let doc = Document::load_mem(&out).unwrap();
    assert_eq!(doc.get_pages().len(), 1);

    let e = inspect(&out).unwrap().expect("attachment found");
    assert_eq!(e.payload, payload());
    assert_eq!(e.stamp, stamp);
    assert_eq!(e.original(&out), orig);
    assert_eq!(e.original_sha256, sha256(orig));
    assert!(e.intact);

    // The drawn code is the payload's code.
    let text = format!("RL1:{}", rl_qr::base45::encode(&payload()));
    let m = rl_qr::render::matrix(&text).unwrap();
    let (w, drawn) = drawn_modules(&out);
    assert_eq!(w, m.width);
    assert_eq!(drawn, m.modules);

    // Anything appended or changed after embedding is detected.
    let mut later = out.clone();
    later.extend_from_slice(b"\n% edited\n");
    assert!(!inspect(&later).unwrap().unwrap().intact);
    let at = rfind(&out, b"/Desc (") + 7;
    let mut edited = out.clone();
    edited[at] = b'X';
    assert!(!inspect(&edited).unwrap().unwrap().intact);
    // An edit inside the original changes its hash.
    let mut inside = out.clone();
    let p = rfind(orig, b"BSc");
    inside[p] = b'M';
    let e = inspect(&inside).unwrap().unwrap();
    assert_ne!(e.original_sha256, sha256(orig));

    // Embedding twice is refused.
    assert!(embed(&out, &payload(), &stamp).is_err());
}

#[test]
fn classic_xref_original() {
    let orig = original();
    assert!(inspect(&orig).unwrap().is_none());
    check_roundtrip(&orig);
}

#[test]
fn xref_stream_original() {
    let mut doc = Document::load_mem(&original()).unwrap();
    let mut modern = Vec::new();
    doc.save_modern(&mut modern).unwrap();
    assert!(!String::from_utf8_lossy(&modern).contains("\nxref\n"));
    check_roundtrip(&modern);
}

#[test]
fn rejects_non_pdf() {
    let stamp = Stamp::default_for_simple("");
    assert!(embed(b"not a pdf", &payload(), &stamp).is_err());
    assert!(inspect(b"not a pdf").is_err());
}
