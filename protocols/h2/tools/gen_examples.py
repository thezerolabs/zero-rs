#!/usr/bin/env python3
"""Generates src/hpack/examples.rs from the examples in RFC 7541, Appendix C.

Usage: python3 -I gen_examples.py path/to/rfc7541.txt | rustfmt --edition 2024 > ../src/hpack/examples.rs
"""
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
text = text[text.rindex("Appendix C.  Examples"):text.rindex("Acknowledgments")]
# Drop the page breaks: a footer, a form feed and a header.
text = re.sub(r"\n+Peon & Ruellan +Standards Track +\[Page \d+\]\n\f\nRFC 7541 +HPACK +May 2015\n+", "\n\n", text)
assert "\f" not in text and "[Page" not in text

heading = re.compile(r"^C\.(\d)\.(?:(\d)\.)?  (.*)$", re.M)
marks = list(heading.finditer(text))
sections = []
for i, m in enumerate(marks):
    body = text[m.end():marks[i + 1].start() if i + 1 < len(marks) else len(text)]
    sections.append((int(m[1]), int(m[2]) if m[2] else 0, m[3], body))


def split_field(line):
    """Splits "name: value", where a pseudo-header name starts with a colon."""
    at = line.index(": ", 1)
    return line[:at], line[at + 2:]


def between(body, start, end):
    """The lines between two markers, without blank ones or indentation."""
    a = re.search(start, body)
    assert a, start
    rest = body[a.end():]
    if end is not None:
        b = re.search(end, rest)
        assert b, end
        rest = rest[:b.start()]
    return [line.strip() for line in rest.split("\n") if line.strip()]


# C.1: integers. The title gives the value and the prefix, the diagram gives
# the octets. Bits marked X lie before the prefix and are taken as zero.
integers = []
for major, minor, title, body in sections:
    if major != 1 or minor == 0:
        continue
    m = re.fullmatch(r"Example \d: Encoding (\d+) (?:Using a (\d)-Bit Prefix|Starting at an Octet Boundary)", title)
    assert m, title
    value, prefix = int(m[1]), int(m[2] or 8)
    rows = re.findall(r"^ +\|((?: [X01] \|){8})", body, re.M)
    assert rows, title
    octets = []
    for row in rows:
        bits = row.replace("|", "").split()
        assert len(bits) == 8
        octets.append(int("".join("0" if b == "X" else b for b in bits), 2))
    first = re.findall(r"[X01]", rows[0])
    assert first.count("X") == 8 - prefix and "X" not in first[8 - prefix:], title
    # Check the octets against the algorithm of section 5.1.
    limit = (1 << prefix) - 1
    if value < limit:
        expect = [value]
    else:
        expect, rest = [limit], value - limit
        while rest >= 128:
            expect.append(rest % 128 + 128)
            rest //= 128
        expect.append(rest)
    assert octets == expect, (title, octets, expect)
    integers.append((value, prefix, octets))
assert [v for v, _, _ in integers] == [10, 1337, 42]

# C.2 to C.6: header blocks. C.2 holds independent examples; each of C.3 to
# C.6 is a run of blocks on one connection.
series = []
for major, minor, title, body in sections:
    if major < 2:
        continue
    if minor == 0:
        m = re.search(r"SETTINGS_HEADER_TABLE_SIZE is set to the value of\s+(\d+)\s+octets", body)
        max_size = int(m[1]) if m else 4096
        if major > 2:
            series.append((f"C.{major}", max_size, []))
        continue
    fields = [split_field(l) for l in between(body, r"Header list to encode:", r"Hex dump of encoded data:")]
    dump = between(body, r"Hex dump of encoded data:", r"Decoding process:")
    lines = []
    for line in dump:
        hexpart, _, shown = line.partition("|")
        hexpart = hexpart.strip()
        assert re.fullmatch(r"[0-9a-f]{2,4}( [0-9a-f]{4})*( [0-9a-f]{2})?", hexpart), line
        octets = bytes.fromhex(hexpart.replace(" ", ""))
        # The printable column of the dump must agree with the octets. A
        # space at the end of the column is lost with the end of the line.
        shown = shown[1:].ljust(len(octets))
        assert len(shown) == len(octets), line
        for ch, octet in zip(shown, octets):
            assert ch == (chr(octet) if 0x20 <= octet < 0x7f else "."), line
        lines.append(hexpart)

    if re.search(r"Dynamic [Tt]able \(after decoding\): empty\.", body):
        table, table_size = [], 0
    else:
        rows = between(body, r"Dynamic Table \(after decoding\):", r"Decoded header list:")
        m = re.fullmatch(r"Table size: +(\d+)", rows[-1])
        assert m, rows[-1]
        table_size = int(m[1])
        table = []
        for row in rows[:-1]:
            m = re.fullmatch(r"\[ *(\d+)\] \(s = +(\d+)\) (.*)", row)
            if m:
                assert int(m[1]) == len(table) + 1, row
                table.append([int(m[2]), m[3]])
            else:
                # A long entry continues on the next line.
                table[-1][1] += " " + row
        entries = []
        for size, line in table:
            name, value = split_field(line)
            assert size == len(name) + len(value) + 32, line
            entries.append((name, value))
        assert table_size == sum(size for size, _ in table), title
        table = entries
    decoded = [split_field(l) for l in between(body, r"Decoded header list:", None)]
    assert decoded == fields, title
    for name, value in fields + table:
        assert re.fullmatch(r"[\x20-\x7e]*", name + value) and '"' not in name + value and "\\" not in name + value

    block = (f"C.{major}.{minor}", lines, fields, table, table_size)
    if major == 2:
        series.append((f"C.{major}.{minor}", max_size, [block]))
    else:
        series[-1][2].append(block)

assert [name for name, _, _ in series] == ["C.2.1", "C.2.2", "C.2.3", "C.2.4", "C.3", "C.4", "C.5", "C.6"]
assert [len(blocks) for _, _, blocks in series] == [1, 1, 1, 1, 3, 3, 3, 3]
assert [size for _, size, _ in series] == [4096] * 6 + [256] * 2
# The requests and responses with Huffman coding are those without it.
for plain, coded in ((4, 5), (6, 7)):
    for a, b in zip(series[plain][2], series[coded][2]):
        assert a[2:] == b[2:] and a[1] != b[1]


def pairs(items):
    return "&[" + ", ".join(f'("{name}", "{value}")' for name, value in items) + "]"


print("//! The examples of RFC 7541, Appendix C.")
print("//!")
print("//! Generated by `tools/gen_examples.py` from the RFC text. Do not edit.")
print()
print("/// The integers of Appendix C.1: the value, the size of the prefix in bits")
print("/// and the encoding. The bits before the prefix are zero.")
print(f"pub(crate) static INTEGERS: [(u32, u8, &[u8]); {len(integers)}] = [")
for value, prefix, octets in integers:
    print(f"    ({value}, {prefix}, &[" + ", ".join(f"0x{o:02x}" for o in octets) + "]),")
print("];")
print()
print("/// One header block of Appendix C.2 to C.6.")
print("pub(crate) struct Example {")
print("    /// The section the block comes from.")
print("    pub section: &'static str,")
print("    /// The encoded block, line by line as the hex dump prints it.")
print("    pub encoded: &'static [&'static str],")
print("    /// The header list the block decodes to.")
print("    pub fields: &'static [(&'static str, &'static str)],")
print("    /// The dynamic table after the block, newest entry first.")
print("    pub table: &'static [(&'static str, &'static str)],")
print("    /// The size of the dynamic table after the block.")
print("    pub table_size: usize,")
print("}")
print()
print("/// Header blocks that one decoder decodes one after another.")
print("pub(crate) struct Series {")
print("    /// The section the blocks come from.")
print("    pub section: &'static str,")
print("    /// The maximum size of the dynamic table.")
print("    pub max_table_size: usize,")
print("    /// The blocks, in order.")
print("    pub blocks: &'static [Example],")
print("}")
print()
print("/// Every header block example of the appendix.")
print(f"pub(crate) static SERIES: [Series; {len(series)}] = [")
for name, max_size, blocks in series:
    print("    Series {")
    print(f'        section: "{name}",')
    print(f"        max_table_size: {max_size},")
    print("        blocks: &[")
    for section, lines, fields, table, table_size in blocks:
        print("            Example {")
        print(f'                section: "{section}",')
        print("                encoded: &[" + ", ".join(f'"{line}"' for line in lines) + "],")
        print(f"                fields: {pairs(fields)},")
        print(f"                table: {pairs(table)},")
        print(f"                table_size: {table_size},")
        print("            },")
    print("        ],")
    print("    },")
print("];")
