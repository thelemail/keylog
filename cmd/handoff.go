package cmd

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	trusttlog "github.com/thelemail/trust/tlog"
	"golang.org/x/mod/sumdb/note"
)

func newHandoffCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "handoff",
		Short: "Close one log and start the next with a record both log keys sign",
	}
	cmd.AddCommand(newHandoffDraftCmd(), newHandoffSignCmd(), newHandoffVerifyCmd())
	return cmd
}

type handoffPolicies struct{ previous, next string }

func (p *handoffPolicies) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&p.previous, "previous-policy", "", "Policy JSON of the log being closed")
	cmd.Flags().StringVar(&p.next, "next-policy", "", "Policy JSON of the log taking over")
	_ = cmd.MarkFlagRequired("previous-policy")
	_ = cmd.MarkFlagRequired("next-policy")
}

func (p *handoffPolicies) load() (previous, next trusttlog.Policy, err error) {
	if previous, err = readPolicy(p.previous); err != nil {
		return
	}
	next, err = readPolicy(p.next)
	return
}

func readPolicy(path string) (trusttlog.Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return trusttlog.Policy{}, err
	}
	var p trusttlog.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return trusttlog.Policy{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := trusttlog.NewVerifier(p); err != nil {
		return trusttlog.Policy{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func readState(path string, policy trusttlog.Policy) (trusttlog.State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return trusttlog.State{}, err
	}
	checkpoint, err := trusttlog.VerifyCheckpoint(raw, policy, time.Now())
	if err != nil {
		return trusttlog.State{}, fmt.Errorf("%s: %w", path, err)
	}
	if checkpoint.N < 1 {
		return trusttlog.State{}, fmt.Errorf("%s: the log is empty", path)
	}
	return trusttlog.State{TreeSize: checkpoint.N, RootHash: base64.StdEncoding.EncodeToString(checkpoint.Hash[:])}, nil
}

func newHandoffDraftCmd() *cobra.Command {
	var policies handoffPolicies
	var previousCheckpoint, nextCheckpoint, out string
	cmd := &cobra.Command{
		Use:   "draft",
		Short: "Write the unsigned record from the final and first checkpoints",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			previous, next, err := policies.load()
			if err != nil {
				return err
			}
			final, err := readState(previousCheckpoint, previous)
			if err != nil {
				return err
			}
			first, err := readState(nextCheckpoint, next)
			if err != nil {
				return err
			}
			text, err := trusttlog.HandoffText(previous, final, next, first)
			if err != nil {
				return err
			}
			return writeNew(out, text)
		},
	}
	policies.flags(cmd)
	cmd.Flags().StringVar(&previousCheckpoint, "previous-checkpoint", "", "Final checkpoint of the closed log")
	cmd.Flags().StringVar(&nextCheckpoint, "next-checkpoint", "", "First checkpoint of the new log")
	cmd.Flags().StringVar(&out, "out", "handoff.txt", "Path to write the record")
	_ = cmd.MarkFlagRequired("previous-checkpoint")
	_ = cmd.MarkFlagRequired("next-checkpoint")
	return cmd
}

func newHandoffSignCmd() *cobra.Command {
	var in, out, keyPath string
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Add one log key's signature to the record",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			raw, err := os.ReadFile(in)
			if err != nil {
				return err
			}
			key, err := os.ReadFile(keyPath)
			if err != nil {
				return err
			}
			signer, err := note.NewSigner(strings.TrimSpace(string(key)))
			if err != nil {
				return fmt.Errorf("log key: %w", err)
			}
			signed, err := signHandoff(raw, signer)
			if err != nil {
				return err
			}
			return writeNew(out, string(signed))
		},
	}
	cmd.Flags().StringVar(&in, "in", "", "Record to sign")
	cmd.Flags().StringVar(&out, "out", "", "Path to write the signed record")
	cmd.Flags().StringVar(&keyPath, "note-key", "", "Note signing key of the old or the new log")
	for _, name := range []string{"in", "out", "note-key"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}

func signHandoff(raw []byte, signer note.Signer) ([]byte, error) {
	text, signatures, signed := strings.Cut(string(raw), "\n\n")
	if signed {
		text += "\n"
	}
	h, err := trusttlog.ParseHandoff(text)
	if err != nil {
		return nil, err
	}
	id := fmt.Sprintf("%s+%08x+", signer.Name(), signer.KeyHash())
	if !strings.HasPrefix(h.Previous.LogVerifierKey, id) && !strings.HasPrefix(h.Next.LogVerifierKey, id) {
		return nil, errors.New("this key belongs to neither log in the record")
	}
	added, err := note.Sign(&note.Note{Text: text}, signer)
	if err != nil {
		return nil, err
	}
	_, line, _ := strings.Cut(string(added), "\n\n")
	if strings.Contains(signatures, line) {
		return nil, errors.New("this key has already signed the record")
	}
	return []byte(text + "\n" + signatures + line), nil
}

func newHandoffVerifyCmd() *cobra.Command {
	var policies handoffPolicies
	var in string
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Check a record both logs have signed",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			previous, next, err := policies.load()
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(in)
			if err != nil {
				return err
			}
			h, err := trusttlog.VerifyHandoff(string(raw), previous, next)
			if err != nil {
				return err
			}
			printHandoff(c.OutOrStdout(), h, previous)
			return nil
		},
	}
	policies.flags(cmd)
	cmd.Flags().StringVar(&in, "in", "", "Signed record")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func printHandoff(out io.Writer, h trusttlog.Handoff, previous trusttlog.Policy) {
	fmt.Fprintf(out, "closed:  %s at %d entries (%s)\n", h.Previous.Origin, h.Previous.TreeSize, h.Previous.RootHash)
	fmt.Fprintf(out, "current: %s from %d entries (%s)\n", h.Next.Origin, h.Next.TreeSize, h.Next.RootHash)
	fmt.Fprintf(out, "serve the closed log under /epochs/%s/\n", previous.EpochName())
}

func writeNew(path, text string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		return errors.Join(err, f.Close())
	}
	return f.Close()
}
