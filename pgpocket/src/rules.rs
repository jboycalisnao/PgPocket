use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub id: String,
    pub email: String,
    pub record: Option<Value>,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    And,
    Or,
    LParen,
    RParen,
    Op(String),
    Ident(String),
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '(' {
            tokens.push(Token::LParen);
            i += 1;
            continue;
        }
        if c == ')' {
            tokens.push(Token::RParen);
            i += 1;
            continue;
        }
        if i + 1 < chars.len() {
            let two: String = [c, chars[i + 1]].iter().collect();
            match two.as_str() {
                "&&" => {
                    tokens.push(Token::And);
                    i += 2;
                    continue;
                }
                "||" => {
                    tokens.push(Token::Or);
                    i += 2;
                    continue;
                }
                "!=" | ">=" | "<=" | "!~" => {
                    tokens.push(Token::Op(two));
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if matches!(c, '=' | '>' | '<' | '~') {
            tokens.push(Token::Op(c.to_string()));
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                s.push(chars[i]);
                i += 1;
            }
            if i >= chars.len() {
                return Err("Unterminated string literal in rule".to_string());
            }
            i += 1;
            tokens.push(Token::Str(s));
            continue;
        }
        if c.is_ascii_digit() || (c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
        {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let num_str: String = chars[start..i].iter().collect();
            let n = num_str
                .parse::<f64>()
                .map_err(|_| format!("Invalid number '{num_str}' in rule"))?;
            tokens.push(Token::Num(n));
            continue;
        }
        if c == '@' || c.is_ascii_alphanumeric() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '.')
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            match word.as_str() {
                "true" => tokens.push(Token::Bool(true)),
                "false" => tokens.push(Token::Bool(false)),
                "null" => tokens.push(Token::Null),
                _ => tokens.push(Token::Ident(word)),
            }
            continue;
        }
        return Err(format!("Unexpected character '{c}' in rule"));
    }

    Ok(tokens)
}

#[derive(Debug, Clone, PartialEq)]
enum EvalVal {
    Str(String),
    Num(f64),
    Bool(bool),
    Null,
}

impl EvalVal {
    fn from_json(v: &Value) -> Self {
        match v {
            Value::Null => EvalVal::Null,
            Value::Bool(b) => EvalVal::Bool(*b),
            Value::Number(n) => EvalVal::Num(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => EvalVal::Str(s.clone()),
            other => EvalVal::Str(other.to_string()),
        }
    }

    fn as_str(&self) -> String {
        match self {
            EvalVal::Str(s) => s.clone(),
            EvalVal::Num(n) => n.to_string(),
            EvalVal::Bool(b) => b.to_string(),
            EvalVal::Null => String::new(),
        }
    }
}

fn resolve_ident(
    ident: &str,
    auth: Option<&AuthContext>,
    record: Option<&Value>,
    body: Option<&Map<String, Value>>,
) -> EvalVal {
    if let Some(field) = ident.strip_prefix("@request.auth.") {
        let Some(a) = auth else {
            return if field == "id" || field == "email" {
                EvalVal::Str(String::new())
            } else {
                EvalVal::Null
            };
        };
        if field == "id" {
            return EvalVal::Str(a.id.clone());
        }
        if field == "email" {
            return EvalVal::Str(a.email.clone());
        }
        if let Some(rec) = &a.record {
            if let Some(v) = rec.get(field) {
                return EvalVal::from_json(v);
            }
        }
        return EvalVal::Null;
    }

    if let Some(field) = ident.strip_prefix("@request.body.") {
        if let Some(b) = body {
            if let Some(v) = b.get(field) {
                return EvalVal::from_json(v);
            }
        }
        return EvalVal::Null;
    }

    if let Some(rec) = record {
        if let Some(v) = rec.get(ident) {
            return EvalVal::from_json(v);
        }
    }
    EvalVal::Null
}

fn compare_vals(lhs: &EvalVal, op: &str, rhs: &EvalVal) -> bool {
    match op {
        "=" => match (lhs, rhs) {
            (EvalVal::Null, EvalVal::Null) => true,
            (EvalVal::Null, EvalVal::Str(s)) | (EvalVal::Str(s), EvalVal::Null) => s.is_empty(),
            (EvalVal::Bool(a), EvalVal::Bool(b)) => a == b,
            (EvalVal::Num(a), EvalVal::Num(b)) => (a - b).abs() < f64::EPSILON,
            _ => lhs.as_str() == rhs.as_str(),
        },
        "!=" => !compare_vals(lhs, "=", rhs),
        ">" => match (lhs, rhs) {
            (EvalVal::Num(a), EvalVal::Num(b)) => a > b,
            _ => lhs.as_str() > rhs.as_str(),
        },
        ">=" => match (lhs, rhs) {
            (EvalVal::Num(a), EvalVal::Num(b)) => a >= b,
            _ => lhs.as_str() >= rhs.as_str(),
        },
        "<" => match (lhs, rhs) {
            (EvalVal::Num(a), EvalVal::Num(b)) => a < b,
            _ => lhs.as_str() < rhs.as_str(),
        },
        "<=" => match (lhs, rhs) {
            (EvalVal::Num(a), EvalVal::Num(b)) => a <= b,
            _ => lhs.as_str() <= rhs.as_str(),
        },
        "~" => lhs.as_str().to_lowercase().contains(&rhs.as_str().to_lowercase()),
        "!~" => !lhs.as_str().to_lowercase().contains(&rhs.as_str().to_lowercase()),
        _ => false,
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    auth: Option<&'a AuthContext>,
    record: Option<&'a Value>,
    body: Option<&'a Map<String, Value>>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self) -> Result<bool, String> {
        let mut val = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            val = val || rhs;
        }
        Ok(val)
    }

    fn parse_and(&mut self) -> Result<bool, String> {
        let mut val = self.parse_primary()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.pos += 1;
            let rhs = self.parse_primary()?;
            val = val && rhs;
        }
        Ok(val)
    }

    fn parse_primary(&mut self) -> Result<bool, String> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.pos += 1;
            let val = self.parse_or()?;
            if !matches!(self.peek(), Some(Token::RParen)) {
                return Err("Expected ')' in rule".to_string());
            }
            self.pos += 1;
            return Ok(val);
        }
        self.parse_comparison()
    }

    fn parse_operand(&mut self) -> Result<EvalVal, String> {
        let tok = self
            .peek()
            .cloned()
            .ok_or_else(|| "Unexpected end of rule expression".to_string())?;
        self.pos += 1;
        match tok {
            Token::Ident(id) => Ok(resolve_ident(&id, self.auth, self.record, self.body)),
            Token::Str(s) => Ok(EvalVal::Str(s)),
            Token::Num(n) => Ok(EvalVal::Num(n)),
            Token::Bool(b) => Ok(EvalVal::Bool(b)),
            Token::Null => Ok(EvalVal::Null),
            other => Err(format!("Unexpected token {other:?} in rule")),
        }
    }

    fn parse_comparison(&mut self) -> Result<bool, String> {
        let lhs = self.parse_operand()?;
        let op = match self.peek().cloned() {
            Some(Token::Op(op)) => {
                self.pos += 1;
                op
            }
            _ => {
                return Ok(match lhs {
                    EvalVal::Bool(b) => b,
                    EvalVal::Str(s) => !s.is_empty(),
                    EvalVal::Num(n) => n != 0.0,
                    EvalVal::Null => false,
                });
            }
        };
        let rhs = self.parse_operand()?;
        Ok(compare_vals(&lhs, &op, &rhs))
    }
}

/// Evaluates a PocketBase-style rule expression against optional auth context, target record, and request body.
pub fn evaluate_expression(
    expr: &str,
    auth: Option<&AuthContext>,
    record: Option<&Value>,
    body: Option<&Map<String, Value>>,
) -> Result<bool, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Ok(true);
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        auth,
        record,
        body,
    };
    let res = parser.parse_or()?;
    if parser.pos != tokens.len() {
        return Err("Unexpected trailing tokens in rule".to_string());
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evaluates_auth_id_and_ownership() {
        let auth = AuthContext {
            id: "user-123".into(),
            email: "a@example.com".into(),
            record: Some(json!({ "id": "user-123", "verified": true, "role": "editor" })),
        };
        let rec_owned = json!({ "id": "rec-1", "author": "user-123", "published": true });
        let rec_other = json!({ "id": "rec-2", "author": "user-999", "published": false });

        assert!(evaluate_expression("@request.auth.id != ''", Some(&auth), None, None).unwrap());
        assert!(!evaluate_expression("@request.auth.id != ''", None, None, None).unwrap());
        assert!(evaluate_expression("@request.auth.id = author", Some(&auth), Some(&rec_owned), None).unwrap());
        assert!(!evaluate_expression("@request.auth.id = author", Some(&auth), Some(&rec_other), None).unwrap());
        assert!(evaluate_expression("@request.auth.verified = true && published = true", Some(&auth), Some(&rec_owned), None).unwrap());
        assert!(evaluate_expression("@request.auth.id = author || published = true", None, Some(&rec_owned), None).unwrap());
    }
}
