//! Reading the CSV that PowerShell writes: `Export-Csv` and `ConvertTo-Csv`
//! output, pasted or uploaded, in whatever encoding the console used.

/// Text from bytes: UTF-16 by its byte order mark (or by the zero bytes that
/// ASCII text in UTF-16 is full of), else UTF-8. Bytes that are not valid
/// become U+FFFD.
pub fn decode(bytes: &[u8]) -> String {
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| unit([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [first, 0, ..] if *first != 0 => utf16(bytes, u16::from_le_bytes),
        [0, second, ..] if *second != 0 => utf16(bytes, u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// The records of `text`, split on `delimiter`. Quoted fields may hold
/// delimiters, line breaks and doubled quotes. Blank lines and Windows
/// PowerShell's `#TYPE` line are left out.
pub fn records(text: &str, delimiter: char) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut end = |record: &mut Vec<String>, field: &mut String| {
        record.push(std::mem::take(field));
        let record = std::mem::take(record);
        let blank = record.iter().all(|field| field.trim().is_empty());
        if !blank && !record[0].starts_with("#TYPE ") {
            out.push(record);
        }
    };
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' if quoted => quoted = false,
            // A quote inside an unquoted field is an ordinary character.
            '"' if field.trim().is_empty() => {
                field.clear();
                quoted = true;
            }
            ch if quoted => field.push(ch),
            ch if ch == delimiter => record.push(std::mem::take(&mut field)),
            '\n' | '\r' => end(&mut record, &mut field),
            ch => field.push(ch),
        }
    }
    end(&mut record, &mut field);
    out
}

/// The delimiter of a header line: `Export-Csv -UseCulture` writes `;` in
/// some locales, and a copy from a spreadsheet has tabs.
pub fn delimiter(text: &str) -> char {
    let header = text
        .lines()
        .find(|line| !line.trim().is_empty() && !line.starts_with("#TYPE "))
        .unwrap_or_default();
    [',', ';', '\t']
        .into_iter()
        .max_by_key(|delimiter| (header.matches(*delimiter).count(), *delimiter == ','))
        .unwrap_or(',')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_powershell_encoding_reads_the_same() {
        let text = "Name\r\nZoë\r\n";
        let le: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for bytes in [
            text.as_bytes().to_vec(),
            [b"\xef\xbb\xbf", text.as_bytes()].concat(),
            [b"\xff\xfe".as_slice(), &le].concat(),
            [b"\xfe\xff".as_slice(), &be].concat(),
            le,
            be,
        ] {
            assert_eq!(decode(&bytes), text);
        }
        assert_eq!(decode(b"caf\xe9"), "caf\u{fffd}");
        // An odd trailing byte is dropped, not a panic.
        assert_eq!(decode(b"\xff\xfea\0b"), "a");
    }

    #[test]
    fn quoted_fields_hold_delimiters_quotes_and_line_breaks() {
        let text =
            "#TYPE System.Object\r\n\"a\",\"b, \"\"c\"\"\nd\",e\r\n\r\nf\"g, \"h\" ,\r\n\"open";
        assert_eq!(
            records(text, ','),
            [
                vec!["a", "b, \"c\"\nd", "e"],
                vec!["f\"g", "h ", ""],
                vec!["open"]
            ]
        );
        assert!(records("\r\n \n", ',').is_empty());
    }

    #[test]
    fn the_delimiter_comes_from_the_header() {
        assert_eq!(delimiter("#TYPE a;b;c\n\"A\",\"B\"\n"), ',');
        assert_eq!(delimiter("A;B;C\n1,2;3;4\n"), ';');
        assert_eq!(delimiter("A\tB\n"), '\t');
        assert_eq!(delimiter("one@a.example\n"), ',');
    }
}
