// Account recovery, quantum-safe (DESIGN.md, "Quantum-safe encryption",
// "Account recovery (piece 2)"): every value in recovery-at-unlock-v2.json,
// checked here with Go's own crypto under rules written from DESIGN.md: the
// organization's key and its pin, which key from the server a pin takes, the
// member's recovery key opened with crypto/hpke, what opening refuses, and
// what the server takes as a `resetPasswordKey`.
package main

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

type recoveryFile struct {
	Organization struct {
		ID               string `json:"id"`
		Key              string `json:"key"`
		Seed             string `json:"seed"`
		PublicKey        string `json:"publicKey"`
		Sha256           string `json:"sha256"`
		PrivateFormType2 string `json:"privateFormType2"`
		Fingerprint      string `json:"fingerprint"`
	} `json:"organization"`
	Other struct {
		ID          string `json:"id"`
		PublicKey   string `json:"publicKey"`
		Fingerprint string `json:"fingerprint"`
	} `json:"other"`
	Old struct {
		PublicKey        string `json:"publicKey"`
		Fingerprint      string `json:"fingerprint"`
		ResetPasswordKey string `json:"resetPasswordKey"`
	} `json:"old"`
	Checks []struct {
		Why    string         `json:"why"`
		Answer map[string]any `json:"answer"`
		Pin    string         `json:"pin"`
		Takes  bool           `json:"takes"`
	} `json:"checks"`
	PinForms []struct {
		Why   string  `json:"why"`
		Value string  `json:"value"`
		Pin   *string `json:"pin"`
	} `json:"pinForms"`
	Enrollment struct {
		UserID  string   `json:"userId"`
		UserKey string   `json:"userKey"`
		Context []string `json:"context"`
		Kem     struct {
			Randomness   string `json:"randomness"`
			Enc          string `json:"enc"`
			SharedSecret string `json:"sharedSecret"`
		} `json:"kem"`
		ResetPasswordKey string `json:"resetPasswordKey"`
		Requests         []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
			Body   *struct {
				ResetPasswordKey string `json:"resetPasswordKey"`
			} `json:"body"`
		} `json:"requests"`
	} `json:"enrollment"`
	Opening []struct {
		Name      string   `json:"name"`
		Wrap      string   `json:"wrap"`
		Context   []string `json:"context"`
		RefusedAt string   `json:"refusedAt"`
		Outcome   string   `json:"outcome"`
	} `json:"opening"`
	ServerForms []struct {
		Name    string  `json:"name"`
		Value   string  `json:"value"`
		Refused *string `json:"refused"`
	} `json:"serverForms"`
}

// accountRecovery is the purpose a member's recovery key is wrapped with.
const accountRecovery = 2

var pinRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// pinOf is a hybrid public key's pin: the SHA-256 of all 1,668 bytes,
// base64url without padding.
func pinOf(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// pinForm is a pin as an administrator set it, if it is one: 43 base64url
// characters, with spaces around them trimmed, and only spaces (U+0020): any
// other white space around it is no pin.
func pinForm(value string) (string, bool) {
	trimmed := strings.Trim(value, " ")
	return trimmed, pinRe.MatchString(trimmed)
}

// pinnedKey is the key from the server's answer that a pin takes: only
// `keykeeperKemPublicKey`, standard base64 of a hybrid public key this version
// knows (its form, and both halves keys), whose pin is the pin.
func pinnedKey(answer map[string]any, pin string) ([]byte, bool) {
	text, ok := answer["keykeeperKemPublicKey"].(string)
	if !ok || !publicKeyForm(text) {
		return nil, false
	}
	key, _ := strictBase64(text)
	if _, err := kem.NewPublicKey(key[3:]); err != nil {
		return nil, false
	}
	return key, pinOf(key) == pin
}

// serverRefusal is where the server refuses a membership's
// `resetPasswordKey`, or "" where it takes it: an RSA wrap (types 3 to 6),
// then anything not a wrap of this suite and length, then another purpose,
// then a hash that doesn't name the organization's current public key.
func serverRefusal(text string, organizationPublicKey []byte) string {
	for _, kind := range []string{"3.", "4.", "5.", "6."} {
		if strings.HasPrefix(text, kind) {
			return "rsa"
		}
	}
	body, found := strings.CutPrefix(text, "pq1.")
	if !found {
		return "form"
	}
	raw, ok := strictBase64(body)
	if !ok || len(raw) != wrapLen || raw[0] != format ||
		binary.BigEndian.Uint16(raw[1:3]) != kemID ||
		binary.BigEndian.Uint16(raw[3:5]) != kdfID ||
		binary.BigEndian.Uint16(raw[5:7]) != aeadID {
		return "form"
	}
	if raw[7] != accountRecovery {
		return "purpose"
	}
	sum := sha256.Sum256(organizationPublicKey)
	if !hmac.Equal(raw[8:headerLen], sum[:]) {
		return "recipient"
	}
	return ""
}

func checkRecovery(dir string, v vectorsFile) {
	var r recoveryFile
	readJSON(filepath.Join(dir, "recovery-at-unlock-v2.json"), &r)
	hybridKey := func(name string) string {
		for _, k := range v.Keys {
			if k.Name == name {
				return k.PublicKey
			}
		}
		fail("recovery: hybrid-wrap-v1.json has no key %q", name)
		return ""
	}

	// The organization: its key from its seed, its private form under the
	// organization's key, its pin; the same key as hybrid-wrap-v1.json's Acme.
	org := r.Organization
	me := readerFromSeed(unhex(org.Seed))
	pub, ok := strictBase64(org.PublicKey)
	if !ok {
		fail("recovery: the organization's public key isn't base64")
	}
	same("recovery: the organization's public key", pub, me.publicKey)
	same("recovery: the organization's key is hybrid-wrap-v1.json's Acme", []byte(org.PublicKey), []byte(hybridKey("acme")))
	sum := sha256.Sum256(pub)
	same("recovery: the organization's SHA-256", sum[:], unhex(org.Sha256))
	orgKey, ok := strictBase64(org.Key)
	if !ok || len(orgKey) != 64 {
		fail("recovery: the organization's key isn't 64 bytes of base64")
	}
	same("recovery: the organization's private form", must(openType2(org.PrivateFormType2, orgKey)),
		append([]byte{format, kemID >> 8, kemID & 0xff}, unhex(org.Seed)...))
	same("recovery: the organization's pin", []byte(org.Fingerprint), []byte(pinOf(pub)))

	other, ok := strictBase64(r.Other.PublicKey)
	if !ok {
		fail("recovery: the other key isn't base64")
	}
	same("recovery: the other key is hybrid-wrap-v1.json's Fabrikam", []byte(r.Other.PublicKey), []byte(hybridKey("fabrikam")))
	same("recovery: the other key's pin", []byte(r.Other.Fingerprint), []byte(pinOf(other)))
	if r.Other.Fingerprint == org.Fingerprint {
		fail("recovery: the other key's pin is the organization's")
	}

	// Version 1: an RSA key, its pin, its type 4 wrap.
	oldKey, ok := strictBase64(r.Old.PublicKey)
	if !ok {
		fail("recovery: version 1's key isn't base64")
	}
	parsed, err := x509.ParsePKIXPublicKey(oldKey)
	if err != nil {
		fail("recovery: version 1's key isn't SPKI: %v", err)
	}
	if _, isRSA := parsed.(*rsa.PublicKey); !isRSA {
		fail("recovery: version 1's key isn't RSA")
	}
	same("recovery: version 1's pin", []byte(r.Old.Fingerprint), []byte(pinOf(oldKey)))
	if !strings.HasPrefix(r.Old.ResetPasswordKey, "4.") {
		fail("recovery: version 1's wrap isn't type 4")
	}

	// Which key from the server a pin takes.
	for _, c := range r.Checks {
		key, takes := pinnedKey(c.Answer, c.Pin)
		if takes != c.Takes {
			fail("recovery: check %q: takes %v, not %v", c.Why, takes, c.Takes)
		}
		if takes {
			same("recovery: check "+c.Why+": the key taken is the organization's", key, pub)
		}
		checks++
	}
	for _, f := range r.PinForms {
		got, ok := pinForm(f.Value)
		switch {
		case ok && f.Pin != nil && got == *f.Pin:
		case !ok && f.Pin == nil:
		default:
			fail("recovery: pin form %q", f.Why)
		}
		checks++
	}

	// The member's recovery key: made from its randomness, opened as the
	// organization's admin opens it.
	e := r.Enrollment
	same("recovery: the context", []byte(strings.Join(e.Context, "\x00")), []byte(org.ID+"\x00"+e.UserID))
	ss, enc := encapsDerand(pub[3:], unhex(e.Kem.Randomness))
	same("recovery: enc from its randomness", enc, unhex(e.Kem.Enc))
	same("recovery: the shared secret from its randomness", ss, unhex(e.Kem.SharedSecret))
	raw, ok := strictBase64(strings.TrimPrefix(e.ResetPasswordKey, "pq1."))
	if !ok || len(raw) != wrapLen {
		fail("recovery: the wrap isn't 1,785 bytes")
	}
	same("recovery: the wrap's enc", raw[headerLen:headerLen+encLen], unhex(e.Kem.Enc))
	userKey, ok := strictBase64(e.UserKey)
	if !ok {
		fail("recovery: the user key isn't base64")
	}
	same("recovery: Recover account opens the member's user key", must(open(e.ResetPasswordKey, me, accountRecovery, e.Context)), userKey)
	if len(e.Requests) != 2 ||
		e.Requests[0].Method != "GET" || e.Requests[0].Path != fmt.Sprintf("/api/organizations/%s/keys", org.ID) ||
		e.Requests[1].Method != "PUT" ||
		e.Requests[1].Path != fmt.Sprintf("/api/organizations/%s/users/%s/reset-password-enrollment", org.ID, e.UserID) ||
		e.Requests[1].Body == nil || e.Requests[1].Body.ResetPasswordKey != e.ResetPasswordKey {
		fail("recovery: the requests at unlock")
	}
	checks++

	for _, o := range r.Opening {
		_, err := open(o.Wrap, me, accountRecovery, o.Context)
		why, isRefused := err.(refused)
		if !isRefused {
			fail("recovery: opening %q: opened", o.Name)
		}
		outcome := "damaged"
		if why.at == "format" || why.at == "suite" {
			outcome = "newer"
		}
		if why.at != o.RefusedAt || o.Outcome != outcome {
			fail("recovery: opening %q: refused at %s (%s), not %s (%s)", o.Name, why.at, outcome, o.RefusedAt, o.Outcome)
		}
		checks++
	}

	for _, f := range r.ServerForms {
		got := serverRefusal(f.Value, pub)
		want := ""
		if f.Refused != nil {
			want = *f.Refused
		}
		if got != want {
			fail("recovery: server form %q: %q, not %q", f.Name, got, want)
		}
		checks++
	}
}
