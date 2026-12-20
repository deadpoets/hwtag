package ykpiv

import (
	"errors"
	"testing"

	"filippo.io/age"
	"github.com/deadpoets/hwtag/internal/tagtest"
)

// legacyTo wraps to i as a p256tag stanza, the form age 1.3 wrote.
func legacyTo(t testing.TB, i *Identity) []*age.Stanza {
	t.Helper()
	r, err := i.Recipient()
	if err != nil {
		t.Fatal(err)
	}
	s, err := tagtest.LegacyStanza(r, i.Pub, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	return []*age.Stanza{s}
}

// age 1.4 writes p256tagv2 and age 1.3 wrote p256tag. One key must find its
// stanza in both, and a stanza of one version must not pass as the other.
// The card path itself needs hardware, so "found" here means the PIN is
// asked for, which only happens once the tag has matched.
func TestUnwrapStanzaVersions(t *testing.T) {
	i := newIdentity(t)
	stop := errors.New("stop before card")

	v2 := wrapTo(t, i)
	if v2[0].Type != "p256tagv2" {
		t.Fatalf("age wraps as %q; this test assumes p256tagv2", v2[0].Type)
	}
	for name, ss := range map[string][]*age.Stanza{"p256tag": legacyTo(t, i), "p256tagv2": v2} {
		asked := false
		i.PIN = func() (string, error) { asked = true; return "", stop }
		if _, err := i.Unwrap(ss); !errors.Is(err, stop) || !asked {
			t.Errorf("%s: got %v (asked=%v), want our stanza found and the PIN prompt's error", name, err, asked)
		}
	}

	// The two versions compute the tag differently, so a relabelled stanza
	// is nobody's: it is skipped without a PIN prompt.
	i.PIN = func() (string, error) {
		t.Error("PIN requested for a relabelled stanza")
		return "", nil
	}
	for from, s := range map[string]*age.Stanza{"p256tag": legacyTo(t, i)[0], "p256tagv2": v2[0]} {
		to := "p256tagv2"
		if from == to {
			to = "p256tag"
		}
		relabelled := &age.Stanza{Type: to, Args: s.Args, Body: s.Body}
		if _, err := i.Unwrap([]*age.Stanza{relabelled}); !errors.Is(err, age.ErrIncorrectIdentity) {
			t.Errorf("%s relabelled %s: got %v, want ErrIncorrectIdentity", from, to, err)
		}
	}
}
