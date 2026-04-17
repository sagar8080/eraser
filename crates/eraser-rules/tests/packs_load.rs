use eraser_rules::load_default_builtin_packs;

#[test]
fn builtin_packs_parse() {
    let packs = load_default_builtin_packs().expect("builtin packs should parse");
    assert_eq!(packs.len(), 3);
    let ids: Vec<_> = packs.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(&"secrets"));
    assert!(ids.contains(&"malware-indicators"));
    assert!(ids.contains(&"suspicious-leaks"));
}
