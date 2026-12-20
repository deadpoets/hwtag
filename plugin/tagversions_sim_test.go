//go:build agetpmsim

package plugin

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"filippo.io/age"
	"github.com/deadpoets/hwtag/internal/tagtest"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

// age 1.4 writes p256tagv2 and age 1.3 wrote p256tag. One TPM key must
// decrypt both, and a stanza of one version must not pass as the other.
func TestTagStanzaVersions(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()
	SetLogger(io.Discard)

	// A key without a PIN, so the case below that fails inside the TPM's
	// reach costs no dictionary-attack attempt.
	identity, recipient, err := CreateIdentity(tpm, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity.Callbacks(nil, tpm, func() ([]byte, error) {
		t.Error("PIN asked for a key that has none")
		return nil, nil
	})
	fileKey := bytes.Repeat([]byte{0x42}, 16)

	v2, err := recipient.Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	if v2[0].Type != "p256tagv2" {
		t.Fatalf("age wraps as %q; this test assumes p256tagv2", v2[0].Type)
	}
	v1, err := tagtest.LegacyStanza(recipient, identity.Publickey(), fileKey)
	if err != nil {
		t.Fatal(err)
	}
	stanzas := map[string]*age.Stanza{"p256tag": v1, "p256tagv2": v2[0]}
	other := map[string]string{"p256tag": "p256tagv2", "p256tagv2": "p256tag"}

	for name, s := range stanzas {
		t.Run(name, func(t *testing.T) {
			got, err := identity.Unwrap([]*age.Stanza{s})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, fileKey) {
				t.Fatal("wrong file key")
			}
			dst := make([]byte, 16)
			if err := NewTPMTagIdentity(tpm, nil, identity).UnwrapInto(dst, []*age.Stanza{s}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(dst, fileKey) {
				t.Fatal("UnwrapInto: wrong file key")
			}
		})

		// The two versions compute the tag differently, so a relabelled
		// stanza is nobody's and never reaches the TPM.
		t.Run(name+" relabelled", func(t *testing.T) {
			relabelled := &age.Stanza{Type: other[name], Args: s.Args, Body: s.Body}
			identity.Callbacks(nil, nopTPM{}, nil)
			defer identity.Callbacks(nil, tpm, nil)
			if _, err := identity.Unwrap([]*age.Stanza{relabelled}); !errors.Is(err, age.ErrIncorrectIdentity) {
				t.Fatalf("got %v, want ErrIncorrectIdentity", err)
			}
		})

		// With the tag recomputed for the other version, the stanza is
		// taken as ours, but the HPKE info names the stanza type, so the
		// file key does not come out.
		t.Run(name+" relabelled with a matching tag", func(t *testing.T) {
			computeTag := recipient.Tag
			if other[name] == "p256tagv2" {
				computeTag = recipient.TagV2
			}
			enc, err := b64Decode(s.Args[1])
			if err != nil {
				t.Fatal(err)
			}
			tg, err := computeTag(enc)
			if err != nil {
				t.Fatal(err)
			}
			forged := &age.Stanza{Type: other[name], Args: []string{b64Encode(tg[:4]), s.Args[1]}, Body: s.Body}
			got, err := identity.Unwrap([]*age.Stanza{forged})
			if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
				t.Fatalf("got %v, want the stanza found and refused", err)
			}
			if got != nil {
				t.Fatal("a file key came out of a relabelled stanza")
			}
		})
	}
}
