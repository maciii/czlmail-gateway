use std::collections::BTreeMap;

use super::body::Part;
use crate::pkg::imapc::BodyPart;

fn map(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
    kv.iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn part_name() {
    type Params<'a> = &'a [(&'a str, &'a str)];
    let cases: &[(&str, Params, Params, &str)] = &[
        (
            "plain filename",
            &[("name", "report.pdf")],
            &[("filename", "report.pdf")],
            "report.pdf",
        ),
        // Exchange's BODYSTRUCTURE: the "*" is gone, the value is still encoded.
        (
            "exchange bare extended value",
            &[("name", "=?UTF-8?Q?r=C3=A9sum=C3=A9_2=2Epdf?=")],
            &[
                ("filename", "UTF-8''r%C3%A9sum%C3%A9%202.pdf"),
                ("size", "1234"),
            ],
            "résumé 2.pdf",
        ),
        (
            "bare extended value, lower-case charset and language",
            &[],
            &[("filename", "utf-8'cs'%C5%BElu%C5%A5ou%C4%8Dk%C3%BD.pdf")],
            "žluťoučký.pdf",
        ),
        (
            "bare extended value in a legacy charset",
            &[],
            &[("filename", "iso-8859-2''%BElu%BBou%E8k%FD.txt")],
            "žluťoučký.txt",
        ),
        (
            "starred parameter",
            &[],
            &[("filename*", "utf-8''na%C3%AFve.txt")],
            "naïve.txt",
        ),
        (
            "starred parameter in a legacy charset",
            &[],
            &[("filename*", "windows-1250''%9Elu%9Dou%E8k%FD.txt")],
            "žluťoučký.txt",
        ),
        (
            "continuations",
            &[],
            &[("filename*0*", "utf-8''a%C3%A9"), ("filename*1", "b.txt")],
            "aéb.txt",
        ),
        (
            "encoded word in name",
            &[("name", "=?UTF-8?B?xI1hag==?=.txt")],
            &[],
            "čaj.txt",
        ),
        (
            "apostrophes in an ordinary name",
            &[],
            &[("filename", "Mac's 'draft'.pdf")],
            "Mac's 'draft'.pdf",
        ),
        (
            "unknown charset is left alone",
            &[],
            &[("filename", "notes'v2'final.txt")],
            "notes'v2'final.txt",
        ),
        (
            "bad escape is left alone",
            &[],
            &[("filename", "utf-8''100%.txt")],
            "utf-8''100%.txt",
        ),
    ];
    for (desc, params, disp, want) in cases {
        let p = Part {
            node: BodyPart {
                typ: "application".to_string(),
                subtype: "pdf".to_string(),
                params: map(params),
                disp_params: map(disp),
                ..BodyPart::default()
            },
            part_id: String::new(),
            root: false,
            children: Vec::new(),
        };
        assert_eq!(p.name(), *want, "{desc}");
    }
}
