//! Minimal JSON parser that remembers the line of every value.

#[derive(Debug, Clone, PartialEq)]
pub enum V {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Node>),
    Obj(Vec<(String, Node)>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub v: V,
    pub line: usize,
}

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        match &self.v {
            V::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, n)| n),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match &self.v {
            V::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn arr(&self) -> Option<&[Node]> {
        match &self.v {
            V::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn obj(&self) -> Option<&[(String, Node)]> {
        match &self.v {
            V::Obj(m) => Some(m),
            _ => None,
        }
    }
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    line: usize,
}

pub fn parse(text: &str) -> Result<Node, String> {
    let mut p = P {
        b: text.as_bytes(),
        i: 0,
        line: 1,
    };
    p.skip();
    let n = p.value(0)?;
    p.skip();
    if p.i != p.b.len() {
        return Err(format!("line {}: trailing characters", p.line));
    }
    Ok(n)
}

impl<'a> P<'a> {
    fn skip(&mut self) {
        while self.i < self.b.len() {
            match self.b[self.i] {
                b'\n' => {
                    self.line += 1;
                    self.i += 1;
                }
                b' ' | b'\t' | b'\r' => self.i += 1,
                0xEF if self.i == 0
                    && self.b.len() >= 3
                    && self.b[1] == 0xBB
                    && self.b[2] == 0xBF =>
                {
                    self.i += 3
                }
                _ => break,
            }
        }
    }

    fn err<T>(&self, m: &str) -> Result<T, String> {
        Err(format!("line {}: {}", self.line, m))
    }

    fn value(&mut self, depth: usize) -> Result<Node, String> {
        if depth > 64 {
            return self.err("nesting too deep");
        }
        let line = self.line;
        if self.i >= self.b.len() {
            return self.err("unexpected end");
        }
        let v = match self.b[self.i] {
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                self.skip();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                } else {
                    loop {
                        self.skip();
                        if self.peek() != Some(b'"') {
                            return self.err("expected string key");
                        }
                        let kl = self.line;
                        let k = self.string()?;
                        self.skip();
                        if self.peek() != Some(b':') {
                            return self.err("expected ':'");
                        }
                        self.i += 1;
                        self.skip();
                        let mut n = self.value(depth + 1)?;
                        if n.line != kl {
                            n.line = kl;
                        }
                        m.push((k, n));
                        self.skip();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or '}'"),
                        }
                    }
                }
                V::Obj(m)
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.skip();
                if self.peek() == Some(b']') {
                    self.i += 1;
                } else {
                    loop {
                        self.skip();
                        a.push(self.value(depth + 1)?);
                        self.skip();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or ']'"),
                        }
                    }
                }
                V::Arr(a)
            }
            b'"' => V::Str(self.string()?),
            b't' => self.lit("true", V::Bool(true))?,
            b'f' => self.lit("false", V::Bool(false))?,
            b'n' => self.lit("null", V::Null)?,
            b'-' | b'0'..=b'9' => {
                let s = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                V::Num(String::from_utf8_lossy(&self.b[s..self.i]).to_string())
            }
            _ => return self.err("unexpected character"),
        };
        Ok(Node { v, line })
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn lit(&mut self, w: &str, v: V) -> Result<V, String> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(v)
        } else {
            self.err("bad literal")
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            if self.i >= self.b.len() {
                return self.err("unterminated string");
            }
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => break,
                b'\n' => return self.err("newline in string"),
                b'\\' => {
                    if self.i >= self.b.len() {
                        return self.err("bad escape");
                    }
                    let e = self.b[self.i];
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' | b'f' => out.push(b' '),
                        b'/' => out.push(b'/'),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp)
                                && self.b[self.i..].starts_with(b"\\u")
                            {
                                self.i += 2;
                                let lo = self.hex4()?;
                                cp = 0x10000
                                    + ((cp - 0xD800) << 10)
                                    + (lo.wrapping_sub(0xDC00) & 0x3FF);
                            }
                            let ch = char::from_u32(cp).unwrap_or('?');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return self.err("bad escape"),
                    }
                }
                _ => out.push(c),
            }
        }
        Ok(String::from_utf8_lossy(&out).to_string())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return self.err("bad unicode escape");
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap_or("");
        self.i += 4;
        u32::from_str_radix(s, 16).or_else(|_| self.err("bad unicode escape"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_with_lines() {
        let n = parse("{\n \"a\": [1, true, null],\n \"b\": {\"c\": \"x\\u0041\"}\n}").unwrap();
        assert_eq!(n.get("a").unwrap().line, 2);
        assert_eq!(n.get("b").unwrap().get("c").unwrap().str(), Some("xA"));
        assert_eq!(n.get("b").unwrap().line, 3);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse("{\"a\": }").is_err());
        assert!(parse("[1, 2").is_err());
        assert!(parse("{} x").is_err());
    }

    #[test]
    fn keeps_utf8() {
        let n = parse("\"caf\u{e9}\"").unwrap();
        assert_eq!(n.str(), Some("caf\u{e9}"));
    }
}
