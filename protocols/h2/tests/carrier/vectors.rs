//! The header blocks of RFC 7541, Appendix C, as bytes, for the tests that
//! need blocks which change the state of the compression.

#[allow(dead_code)]
#[path = "../../src/hpack/examples.rs"]
mod examples;

/// Block number `index` of the series of blocks in `section` of the RFC.
pub fn block(section: &str, index: usize) -> Vec<u8> {
    let series = examples::SERIES
        .iter()
        .find(|series| series.section == section)
        .unwrap_or_else(|| panic!("the RFC has no section {section}"));
    let digits: Vec<u8> = series.blocks[index]
        .encoded
        .iter()
        .flat_map(|line| line.bytes())
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The header list that block decodes to.
pub fn fields(section: &str, index: usize) -> Vec<(&'static str, &'static str)> {
    let series = examples::SERIES
        .iter()
        .find(|series| series.section == section)
        .unwrap_or_else(|| panic!("the RFC has no section {section}"));
    series.blocks[index].fields.to_vec()
}
