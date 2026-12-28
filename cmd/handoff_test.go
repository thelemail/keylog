package cmd

import (
	"crypto/rand"
	"strings"
	"testing"

	trusttlog "github.com/thelemail/trust/tlog"
	"golang.org/x/mod/sumdb/note"

	"github.com/thelemail/keylog/pkg/vrf"
)

func testLog(t *testing.T, origin string) (trusttlog.Policy, note.Signer) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	_, public := vrf.GenerateKeyBase64()
	return trusttlog.Policy{Origin: origin, LogVerifierKey: vkey, VRFPublicKey: public}, signer
}

func TestHandoffNeedsBothLogKeys(t *testing.T) {
	previous, previousKey := testLog(t, "old.thelemail.test/keys")
	next, nextKey := testLog(t, "new.thelemail.test/keys")
	_, strangerKey := testLog(t, "old.thelemail.test/keys")
	root := strings.Repeat("A", 43) + "="
	draft, err := trusttlog.HandoffText(previous, trusttlog.State{TreeSize: 9, RootHash: root}, next, trusttlog.State{TreeSize: 1, RootHash: root})
	if err != nil {
		t.Fatal(err)
	}
	once, err := signHandoff([]byte(draft), previousKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trusttlog.VerifyHandoff(string(once), previous, next); err == nil {
		t.Fatal("one signature was enough")
	}
	if _, err := signHandoff(once, previousKey); err == nil {
		t.Fatal("the same key signed twice")
	}
	both, err := signHandoff(once, nextKey)
	if err != nil {
		t.Fatal(err)
	}
	h, err := trusttlog.VerifyHandoff(string(both), previous, next)
	if err != nil || h.Previous.TreeSize != 9 || h.Next.TreeSize != 1 {
		t.Fatal(h, err)
	}
	if _, err := signHandoff([]byte(draft), strangerKey); err == nil {
		t.Fatal("a key of neither log signed")
	}
	if _, err := signHandoff([]byte("new.thelemail.test/keys\n1\n"+root+"\n"), nextKey); err == nil {
		t.Fatal("a checkpoint was signed as a handoff")
	}
}
