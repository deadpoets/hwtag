// Package tagtest builds stanzas for hwtag's tests.
package tagtest

import (
	"crypto/ecdh"
	"encoding/base64"

	"filippo.io/age"
	"filippo.io/age/tag"
	"filippo.io/hpke"
)

// LegacyStanza wraps fileKey to r as a p256tag stanza, the form age 1.3
// wrote. age 1.4's Recipient.Wrap only writes p256tagv2, so the tests that
// prove old files still decrypt have to build the old stanza themselves. pub
// is r's public key.
func LegacyStanza(r *tag.Recipient, pub *ecdh.PublicKey, fileKey []byte) (*age.Stanza, error) {
	pk, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(pub.Bytes())
	if err != nil {
		return nil, err
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/p256tag"))
	if err != nil {
		return nil, err
	}
	ct, err := s.Seal(nil, fileKey)
	if err != nil {
		return nil, err
	}
	t, err := r.Tag(enc)
	if err != nil {
		return nil, err
	}
	b64 := base64.RawStdEncoding.EncodeToString
	return &age.Stanza{Type: "p256tag", Args: []string{b64(t[:4]), b64(enc)}, Body: ct}, nil
}
