use seha_core::gateway::welcome;
use seha_core::value::Value;
use std::path::Path;

#[test]
fn shared_cases() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/welcome");
    let mut n = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let d = entry.unwrap().path();
        let c = seha_core::json::decode(&std::fs::read(d.join("case.json")).unwrap()).unwrap();
        let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let b = |k: &str| c.get(k) == Some(&Value::Bool(true));
        let routes: Vec<welcome::Route> = match c.get("routes") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|r| {
                    let f = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    welcome::Route {
                        method: f("method"),
                        path: f("path"),
                        access: f("access"),
                        id: f("id"),
                    }
                })
                .collect(),
            _ => vec![],
        };
        let min = match c.get("min_length") {
            Some(Value::Int(n)) => *n,
            _ => 0,
        };
        let got = welcome::page(
            &s("accept_language"),
            &s("project"),
            &s("addr"),
            &s("core"),
            &s("core_id"),
            min,
            b("login"),
            b("signup"),
            &routes,
        )
        .unwrap();
        let want = std::fs::read_to_string(d.join("expected.html")).unwrap();
        assert!(got == want, "{}: page differs", d.display());
        assert_eq!(welcome::csp(), s("csp"));
        n += 1;
    }
    assert!(n > 0);
}
