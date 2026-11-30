package main

import (
	"crypto/tls"
	"errors"
	"unicode"
)

type tlsCertificate = tls.Certificate

// splitArgs does POSIX-shell-like word splitting (quotes, backslashes; no
// expansion, no pipes). The command runs directly, not through a shell.
func splitArgs(s string) ([]string, error) {
	var out []string
	var cur []rune
	has := false
	var q rune
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			} else {
				cur = append(cur, c)
			}
		case q == '"':
			if c == '"' {
				q = 0
			} else if c == '\\' && i+1 < len(rs) && (rs[i+1] == '"' || rs[i+1] == '\\' || rs[i+1] == '$' || rs[i+1] == '`') {
				i++
				cur = append(cur, rs[i])
			} else {
				cur = append(cur, c)
			}
		case c == '\'' || c == '"':
			q, has = c, true
		case c == '\\' && i+1 < len(rs):
			i++
			cur, has = append(cur, rs[i]), true
		case unicode.IsSpace(c):
			if has {
				out = append(out, string(cur))
			}
			cur, has = cur[:0], false
		default:
			cur, has = append(cur, c), true
		}
	}
	if q != 0 {
		return nil, errors.New("unterminated quote in command")
	}
	if has {
		out = append(out, string(cur))
	}
	return out, nil
}
