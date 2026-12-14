//! RFC 5322 address lists, parsed with the rules of Go's net/mail: the same
//! input is accepted or refused, and the same addr-spec comes out. Display
//! names are consumed but not returned; sending only needs the addresses.

/// The input is not a valid address or address list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Invalid;

type Result<T> = std::result::Result<T, Invalid>;

/// Parses a single address (Go `mail.ParseAddress`) and returns its addr-spec.
pub(super) fn parse_address(s: &str) -> Result<String> {
    let mut p = Parser { s: s.as_bytes() };
    let addrs = p.parse_address(true)?;
    if !p.skip_cfws() || !p.s.is_empty() {
        return Err(Invalid);
    }
    match addrs.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(Invalid),
    }
}

/// Parses an address list (Go `mail.AddressParser.ParseList`).
pub(super) fn parse_list(s: &[u8]) -> Result<Vec<String>> {
    let mut p = Parser { s };
    let mut list = Vec::new();
    loop {
        p.skip_space();
        // Empty entries are allowed (RFC 5322 obs-addr-list).
        if p.consume(b',') {
            continue;
        }
        list.extend(p.parse_address(true)?);
        if !p.skip_cfws() {
            return Err(Invalid);
        }
        if p.s.is_empty() {
            break;
        }
        if p.peek() != Some(b',') {
            return Err(Invalid);
        }
        while p.consume(b',') {
            p.skip_space();
        }
        if p.s.is_empty() {
            break;
        }
    }
    Ok(list)
}

enum Rune {
    End,
    Bad,
    Char(char, usize),
}

/// Decodes the first UTF-8 character, like Go's utf8.DecodeRune.
fn rune(s: &[u8]) -> Rune {
    if s.is_empty() {
        return Rune::End;
    }
    let head = &s[..s.len().min(4)];
    let valid = match std::str::from_utf8(head) {
        Ok(t) => t,
        Err(e) => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or_default(),
    };
    match valid.chars().next() {
        Some(c) => Rune::Char(c, c.len_utf8()),
        None => Rune::Bad,
    }
}

fn is_vchar(c: char) -> bool {
    ('!'..='~').contains(&c) || !c.is_ascii()
}

fn is_atext(c: char, dot: bool) -> bool {
    match c {
        '.' => dot,
        '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '"' => false,
        _ => is_vchar(c),
    }
}

fn is_qtext(c: char) -> bool {
    c != '\\' && c != '"' && is_vchar(c)
}

fn is_dtext(c: char) -> bool {
    c != '[' && c != ']' && c != '\\' && is_vchar(c)
}

fn is_wsp(c: char) -> bool {
    c == ' ' || c == '\t'
}

struct Parser<'a> {
    s: &'a [u8],
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.first().copied()
    }

    fn consume(&mut self, c: u8) -> bool {
        match self.s.split_first() {
            Some((&b, rest)) if b == c => {
                self.s = rest;
                true
            }
            _ => false,
        }
    }

    fn skip_space(&mut self) {
        while let [b' ' | b'\t', rest @ ..] = self.s {
            self.s = rest;
        }
    }

    /// Skips folding white space and comments; false for an unclosed comment.
    fn skip_cfws(&mut self) -> bool {
        self.skip_space();
        while self.consume(b'(') {
            if !self.consume_comment() {
                return false;
            }
            self.skip_space();
        }
        true
    }

    /// Consumes a comment whose '(' is already consumed.
    fn consume_comment(&mut self) -> bool {
        let mut depth = 1;
        while depth > 0 {
            let Some((&b, rest)) = self.s.split_first() else {
                break;
            };
            self.s = rest;
            match b {
                b'\\' if !rest.is_empty() => self.s = &rest[1..],
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
        }
        depth == 0
    }

    fn parse_address(&mut self, handle_group: bool) -> Result<Vec<String>> {
        self.skip_space();
        if self.s.is_empty() {
            return Err(Invalid);
        }
        // address = mailbox / group; mailbox = name-addr / addr-spec.
        if let Ok(spec) = self.consume_addr_spec() {
            self.skip_space();
            if self.peek() == Some(b'(') {
                self.consume_display_name_comment()?;
            }
            return Ok(vec![spec]);
        }
        if self.peek() != Some(b'<') {
            self.consume_phrase()?;
        }
        self.skip_space();
        if handle_group && self.consume(b':') {
            return self.consume_group_list();
        }
        if !self.consume(b'<') {
            return Err(Invalid);
        }
        let spec = self.consume_addr_spec()?;
        if !self.consume(b'>') {
            return Err(Invalid);
        }
        Ok(vec![spec])
    }

    fn consume_group_list(&mut self) -> Result<Vec<String>> {
        let mut group = Vec::new();
        self.skip_space();
        if self.consume(b';') {
            return if self.skip_cfws() {
                Ok(group)
            } else {
                Err(Invalid)
            };
        }
        loop {
            self.skip_space();
            // Embedded groups are not allowed.
            group.extend(self.parse_address(false)?);
            if !self.skip_cfws() {
                return Err(Invalid);
            }
            if self.consume(b';') {
                if !self.skip_cfws() {
                    return Err(Invalid);
                }
                return Ok(group);
            }
            if !self.consume(b',') {
                return Err(Invalid);
            }
        }
    }

    /// Parses an addr-spec; on failure nothing is consumed.
    fn consume_addr_spec(&mut self) -> Result<String> {
        let orig = self.s;
        let r = self.addr_spec();
        if r.is_err() {
            self.s = orig;
        }
        r
    }

    fn addr_spec(&mut self) -> Result<String> {
        self.skip_space();
        let local = match self.peek() {
            None => return Err(Invalid),
            Some(b'"') => {
                let q = self.consume_quoted_string()?;
                if q.is_empty() {
                    return Err(Invalid);
                }
                q
            }
            Some(_) => self.consume_atom(true, false)?,
        };
        if !self.consume(b'@') {
            return Err(Invalid);
        }
        self.skip_space();
        let domain = match self.peek() {
            None => return Err(Invalid),
            Some(b'[') => self.consume_domain_literal()?,
            Some(_) => self.consume_atom(true, false)?,
        };
        Ok(format!("{local}@{domain}"))
    }

    fn consume_atom(&mut self, dot: bool, permissive: bool) -> Result<String> {
        let mut i = 0;
        loop {
            match rune(&self.s[i..]) {
                Rune::End => break,
                Rune::Bad => return Err(Invalid),
                Rune::Char(c, n) => {
                    if !is_atext(c, dot) {
                        break;
                    }
                    i += n;
                }
            }
        }
        if i == 0 {
            return Err(Invalid);
        }
        let atom = String::from_utf8_lossy(&self.s[..i]).into_owned();
        self.s = &self.s[i..];
        if !permissive && (atom.starts_with('.') || atom.contains("..") || atom.ends_with('.')) {
            return Err(Invalid);
        }
        Ok(atom)
    }

    /// Consumes a quoted string starting at '"' and returns its content.
    fn consume_quoted_string(&mut self) -> Result<String> {
        let mut i = 1;
        let mut out = String::new();
        let mut escaped = false;
        loop {
            let (c, n) = match rune(self.s.get(i..).unwrap_or_default()) {
                Rune::End | Rune::Bad => return Err(Invalid),
                Rune::Char(c, n) => (c, n),
            };
            if escaped {
                if !is_vchar(c) && !is_wsp(c) {
                    return Err(Invalid);
                }
                out.push(c);
                escaped = false;
            } else if is_qtext(c) || is_wsp(c) {
                out.push(c);
            } else if c == '"' {
                break;
            } else if c == '\\' {
                escaped = true;
            } else {
                return Err(Invalid);
            }
            i += n;
        }
        self.s = self.s.get(i + 1..).unwrap_or_default();
        Ok(out)
    }

    /// A phrase (display name): one or more words; errors after the first
    /// word end it.
    fn consume_phrase(&mut self) -> Result<()> {
        let mut words = 0;
        loop {
            if words > 0 && !self.skip_cfws() {
                return Err(Invalid);
            }
            self.skip_space();
            if self.s.is_empty() {
                break;
            }
            let word = if self.peek() == Some(b'"') {
                self.consume_quoted_string()
            } else {
                // dot-atom, more permissive than RFC 5322 specifies.
                self.consume_atom(true, true)
            };
            if word.is_err() {
                break;
            }
            words += 1;
        }
        if words == 0 {
            return Err(Invalid);
        }
        Ok(())
    }

    fn consume_display_name_comment(&mut self) -> Result<()> {
        if !self.consume(b'(') || !self.consume_comment() {
            return Err(Invalid);
        }
        Ok(())
    }

    fn consume_domain_literal(&mut self) -> Result<String> {
        if !self.consume(b'[') {
            return Err(Invalid);
        }
        let mut dtext = String::new();
        loop {
            match rune(self.s) {
                Rune::End | Rune::Bad => return Err(Invalid),
                Rune::Char(']', _) => break,
                Rune::Char(c, n) => {
                    if !is_dtext(c) {
                        return Err(Invalid);
                    }
                    dtext.push(c);
                    self.s = &self.s[n..];
                }
            }
        }
        if !self.consume(b']') || dtext.parse::<std::net::IpAddr>().is_err() {
            return Err(Invalid);
        }
        Ok(format!("[{dtext}]"))
    }
}
