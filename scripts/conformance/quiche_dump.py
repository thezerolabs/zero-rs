"""Parses single- and multi-stream `quiche-client --dump-json` output.

    python3 -I quiche_dump.py count <file>
    python3 -I quiche_dump.py field <file> <index> <request|response> <header-name>
    python3 -I quiche_dump.py body <file> <index>
    python3 -I quiche_dump.py match <file> <path>
    python3 -I quiche_dump.py summary <file>

Uses `json.JSONDecoder().raw_decode` so multi-stream outputs (concatenated JSON
objects separated by whitespace, or a top-level JSON array of objects) and
multi-KB byte-array bodies are parsed reliably without line-based regexes.
"""

import hashlib
import json
import sys


def load_entries(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    decoder = json.JSONDecoder()
    entries = []
    pos = 0
    length = len(text)
    while pos < length:
        while pos < length and text[pos].isspace():
            pos += 1
        if pos >= length:
            break
        obj, pos = decoder.raw_decode(text, pos)
        if isinstance(obj, list):
            if entries:
                raise ValueError("unexpected JSON array after an earlier stream object")
            for item in obj:
                if not isinstance(item, dict):
                    raise ValueError("expected JSON object for each stream entry")
                entries.append(item)
        elif (
            isinstance(obj, dict)
            and isinstance(obj.get("entries"), list)
            and "request" not in obj
            and "response" not in obj
        ):
            for item in obj["entries"]:
                if not isinstance(item, dict):
                    raise ValueError("expected JSON object for each stream entry")
                entries.append(item)
        elif isinstance(obj, dict):
            entries.append(obj)
        else:
            raise ValueError("expected JSON object or array for stream dump")
    if not entries:
        raise ValueError("quiche dump contains no stream entries")
    return entries


def section_headers(entry, section):
    block = entry.get(section)
    if block is None:
        return []
    if isinstance(block, dict):
        raw = block.get("headers", [])
    elif isinstance(block, list):
        raw = block
    else:
        raise ValueError("unexpected %s section type" % section)
    if not isinstance(raw, list):
        raise ValueError("headers in %s section must be a list" % section)
    pairs = []
    for item in raw:
        if not isinstance(item, dict) or "name" not in item or "value" not in item:
            raise ValueError("malformed header entry in %s section" % section)
        pairs.append((str(item["name"]), str(item["value"])))
    return pairs


def header_value(entry, section, name):
    target = name.lower()
    for key, value in section_headers(entry, section):
        if key.lower() == target:
            return value
    return ""


def entry_body(entry):
    resp = entry.get("response")
    raw = None
    if isinstance(resp, dict) and "body" in resp:
        raw = resp["body"]
    elif "body" in entry:
        raw = entry["body"]
    if raw is None:
        return b""
    if isinstance(raw, list):
        for b in raw:
            if isinstance(b, bool) or not isinstance(b, int) or b < 0 or b > 255:
                raise ValueError("invalid byte value in body array: %r" % (b,))
        return bytes(raw)
    if isinstance(raw, str):
        return raw.encode("utf-8")
    raise ValueError("body must be a list of byte values or null")


def get_entry(entries, raw_index):
    idx = int(raw_index)
    if idx < 0 or idx >= len(entries):
        raise IndexError("stream index %d out of range (0..%d)" % (idx, len(entries) - 1))
    return entries[idx]


def main(argv):
    if len(argv) < 3:
        sys.stderr.write("usage: quiche_dump.py <count|field|body|match|summary> <file> [...]\n")
        return 2
    cmd, path = argv[1], argv[2]
    try:
        entries = load_entries(path)
        if cmd == "count":
            if len(argv) != 3:
                raise ValueError("count takes <file>")
            print(len(entries))
            return 0
        if cmd == "field":
            if len(argv) != 6 or argv[4] not in ("request", "response"):
                raise ValueError("field takes <file> <index> <request|response> <header-name>")
            entry = get_entry(entries, argv[3])
            print(header_value(entry, argv[4], argv[5]))
            return 0
        if cmd == "body":
            if len(argv) != 4:
                raise ValueError("body takes <file> <index>")
            entry = get_entry(entries, argv[3])
            sys.stdout.buffer.write(entry_body(entry))
            return 0
        if cmd == "match":
            if len(argv) != 4:
                raise ValueError("match takes <file> <path>")
            want = argv[3]
            for idx, entry in enumerate(entries):
                if header_value(entry, "request", ":path") == want:
                    print(idx)
                    return 0
            sys.stderr.write("no stream entry matched request :path %r\n" % (want,))
            return 1
        if cmd == "summary":
            if len(argv) != 3:
                raise ValueError("summary takes <file>")
            for idx, entry in enumerate(entries):
                method = header_value(entry, "request", ":method") or "-"
                req_path = header_value(entry, "request", ":path") or "-"
                req_len = header_value(entry, "request", "content-length") or "-"
                status = header_value(entry, "response", ":status") or "-"
                data = entry_body(entry)
                digest = hashlib.sha256(data).hexdigest()[:16]
                print(
                    "%d method=%s path=%s req_len=%s status=%s body_len=%d body_sha256_16=%s"
                    % (idx, method, req_path, req_len, status, len(data), digest)
                )
            return 0
        sys.stderr.write("unknown command: %s\n" % cmd)
        return 2
    except (OSError, ValueError, IndexError, json.JSONDecodeError) as error:
        sys.stderr.write("quiche_dump: %s\n" % error)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
