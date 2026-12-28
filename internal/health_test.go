package internal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/thelemail/keylog/internal/config"
)

type agedCosigner struct {
	name string
	hash uint32
	key  ed25519.PrivateKey
	at   time.Time
}

func (c agedCosigner) Name() string    { return c.name }
func (c agedCosigner) KeyHash() uint32 { return c.hash }

func (c agedCosigner) Sign(msg []byte) ([]byte, error) {
	ts := c.at.Unix()
	sig := make([]byte, 0, 72)
	for shift := 56; shift >= 0; shift -= 8 {
		sig = append(sig, byte(ts>>shift))
	}
	return append(sig, ed25519.Sign(c.key, fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", ts, msg))...), nil
}

func TestCosignaturesFresh(t *testing.T) {
	const origin = "test.thelemail.com/keys"
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		t.Fatal(err)
	}
	logSigner, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	policy := "log " + vkey + "\n"
	var cosigners []agedCosigner
	for i := range 4 {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("w%d.example.org", i)
		ref, err := torchwood.NewCosignatureSigner(name, key)
		if err != nil {
			t.Fatal(err)
		}
		cosigners = append(cosigners, agedCosigner{name: name, hash: ref.KeyHash(), key: key})
		policy += fmt.Sprintf("witness w%d %s\n", i, ref.Verifier())
	}
	policy += "group all 3 w0 w1 w2 w3\nquorum all\n"
	policyPath := filepath.Join(dir, "witness-policy")
	if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	check := cosignaturesFresh(config.Log{
		Path:                 dir,
		Origin:               origin,
		NoteVerifierKey:      vkey,
		WitnessPolicyPath:    policyPath,
		MaxCosignatureAge:    24 * time.Hour,
		HealthCosignatureAge: 8 * time.Minute,
	})
	body := (torchwood.Checkpoint{Origin: origin, Tree: tlog.Tree{N: 1, Hash: sha256.Sum256(nil)}}).String()

	for name, tc := range map[string]struct {
		ages []time.Duration
		ok   bool
	}{
		"all fresh":      {[]time.Duration{0, time.Minute, 2 * time.Minute, 3 * time.Minute}, true},
		"one stale":      {[]time.Duration{0, time.Minute, 2 * time.Minute, time.Hour}, true},
		"third is stale": {[]time.Duration{0, time.Minute, 9 * time.Minute, time.Hour}, false},
	} {
		t.Run(name, func(t *testing.T) {
			signers := []note.Signer{logSigner}
			for i, age := range tc.ages {
				c := cosigners[i]
				c.at = time.Now().Add(-age)
				signers = append(signers, c)
			}
			signed, err := note.Sign(&note.Note{Text: body}, signers...)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "checkpoint"), signed, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := check(context.Background()); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}
