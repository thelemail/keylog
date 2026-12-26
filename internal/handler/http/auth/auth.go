package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
)

type Tokens [][32]byte

func NewTokens(tokens []string) Tokens {
	var out Tokens
	for _, t := range tokens {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, sha256.Sum256([]byte(t)))
		}
	}
	return out
}

func (t Tokens) Authorised(r *http.Request) bool {
	presented, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(presented)))
	match := 0
	for _, known := range t {
		match |= subtle.ConstantTimeCompare(sum[:], known[:])
	}
	return match == 1
}
