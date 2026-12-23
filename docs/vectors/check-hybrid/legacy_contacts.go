// Legacy contacts on the hybrid wrap (DESIGN.md, "Quantum-safe encryption",
// "Piece 5: legacy contacts"): every value in legacy-contacts-v1.json, and
// the encapsulation in legacy-contacts-kem-v1.json made again from its
// randomness, checked with Go's crypto/hpke and crypto/mlkem as the rest of
// this program checks hybrid-wrap-v1.json.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

const legacyContact = 3

type legacyContactsFile struct {
	Purpose struct {
		Purpose int    `json:"purpose"`
		Name    string `json:"name"`
		Info    string `json:"info"`
	} `json:"purpose"`
	EmergencyAccessID string `json:"emergencyAccessId"`
	Grantor           struct {
		Name          string `json:"name"`
		UserID        string `json:"userId"`
		UserKeyBefore string `json:"userKeyBefore"`
		UserKeyAfter  string `json:"userKeyAfter"`
	} `json:"grantor"`
	Contact struct {
		Name             string   `json:"name"`
		UserID           string   `json:"userId"`
		Seed             string   `json:"seed"`
		PublicKey        string   `json:"publicKey"`
		Sha256           string   `json:"sha256"`
		PrivateFormKey   string   `json:"privateFormKey"`
		PrivateFormType2 string   `json:"privateFormType2"`
		Phrase           []string `json:"phrase"`
	} `json:"contact"`
	Wraps []struct {
		Name      string   `json:"name"`
		When      string   `json:"when"`
		Purpose   int      `json:"purpose"`
		Recipient string   `json:"recipient"`
		Context   []string `json:"context"`
		Key       string   `json:"key"`
		Info      string   `json:"info"`
		Aad       string   `json:"aad"`
		Kem       struct {
			From         string `json:"from"`
			Randomness   string `json:"randomness"`
			Enc          string `json:"enc"`
			SharedSecret string `json:"sharedSecret"`
		} `json:"kem"`
		Hpke struct {
			Key       string `json:"key"`
			BaseNonce string `json:"baseNonce"`
		} `json:"hpke"`
		Wrap string `json:"wrap"`
	} `json:"wraps"`
	Refusals []struct {
		Name      string   `json:"name"`
		Wrap      string   `json:"wrap"`
		Reader    string   `json:"reader"`
		Context   []string `json:"context"`
		RefusedAt string   `json:"refusedAt"`
		Outcome   string   `json:"outcome"`
	} `json:"refusals"`
	ServerChecks []struct {
		Name    string  `json:"name"`
		Wrap    string  `json:"wrap"`
		Taken   bool    `json:"taken"`
		Refusal *string `json:"refusal"`
	} `json:"serverChecks"`
}

type kemInputFile struct {
	Recipient        string `json:"recipient"`
	RecipientKeyFrom string `json:"recipientKeyFrom"`
	Randomness       string `json:"randomness"`
	Enc              string `json:"enc"`
	SharedSecret     string `json:"sharedSecret"`
}

// HPKE's LabeledExtract and LabeledExpand (RFC 9180, 4) with HKDF-SHA384,
// written out here only to check the key and base nonce the vectors record
// for each wrap; opening goes through crypto/hpke.
var hpkeSuiteID = []byte{'H', 'P', 'K', 'E', kemID >> 8, kemID & 0xff, kdfID >> 8, kdfID & 0xff, aeadID >> 8, aeadID & 0xff}

func labeledExtract(salt []byte, label string, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha512.Size384)
	}
	m := hmac.New(sha512.New384, salt)
	m.Write([]byte("HPKE-v1"))
	m.Write(hpkeSuiteID)
	m.Write([]byte(label))
	m.Write(ikm)
	return m.Sum(nil)
}

func labeledExpand(prk []byte, label string, info []byte, length int) []byte {
	labeled := []byte{byte(length >> 8), byte(length)}
	labeled = append(labeled, "HPKE-v1"...)
	labeled = append(labeled, hpkeSuiteID...)
	labeled = append(labeled, label...)
	labeled = append(labeled, info...)
	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(sha512.New384, prk)
		m.Write(t)
		m.Write(labeled)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// The key schedule's AEAD key and base nonce, base mode, no PSK.
func hpkeKeyAndNonce(sharedSecret, info []byte) (key, nonce []byte) {
	context := []byte{0}
	context = append(context, labeledExtract(nil, "psk_id_hash", nil)...)
	context = append(context, labeledExtract(nil, "info_hash", info)...)
	secret := labeledExtract(sharedSecret, "secret", nil)
	return labeledExpand(secret, "key", context, 32), labeledExpand(secret, "base_nonce", context, 12)
}

// What the server answers when it's handed a legacy contact's key for the
// contact whose current public key is `recipient` (passbundle-server,
// keykeeper_hybrid::wrap): "" when it takes it; otherwise "rsa" (types 3
// to 6), "form" (not a wrap of this suite and length), "purpose", or
// "recipient".
func serverTakes(text string, purpose int, recipient []byte) string {
	for _, rsa := range []string{"3.", "4.", "5.", "6."} {
		if strings.HasPrefix(text, rsa) {
			return "rsa"
		}
	}
	if !strings.HasPrefix(text, "pq1.") {
		return "form"
	}
	raw, ok := strictBase64(text[4:])
	if !ok || len(raw) < 7 || raw[0] != format ||
		binary.BigEndian.Uint16(raw[1:3]) != kemID || binary.BigEndian.Uint16(raw[3:5]) != kdfID ||
		binary.BigEndian.Uint16(raw[5:7]) != aeadID || len(raw) != wrapLen {
		return "form"
	}
	if int(raw[7]) != purpose {
		return "purpose"
	}
	sum := sha256.Sum256(recipient)
	if !bytes.Equal(raw[8:headerLen], sum[:]) {
		return "recipient"
	}
	return ""
}

func checkLegacyContacts(dir string, words []string, readers map[string]reader, v vectorsFile) {
	var lc legacyContactsFile
	readJSON(filepath.Join(dir, "legacy-contacts-v1.json"), &lc)
	if lc.Purpose.Purpose != legacyContact || lc.Purpose.Name != purposes[legacyContact] {
		fail("legacy contacts: purpose 3, legacy contact")
	}
	same("legacy contacts: the purpose's info", info(legacyContact), unhex(lc.Purpose.Info))

	// Cleo, the contact: hybrid-wrap-v1.json's key, made again from its seed.
	cleo, ok := readers[lc.Contact.Name]
	if !ok {
		fail("legacy contacts: no key %q in hybrid-wrap-v1.json", lc.Contact.Name)
	}
	seed := unhex(lc.Contact.Seed)
	same("legacy contacts: the contact's key from her seed", readerFromSeed(seed).publicKey, cleo.publicKey)
	pub, ok := strictBase64(lc.Contact.PublicKey)
	if !ok {
		fail("legacy contacts: the contact's public key isn't base64")
	}
	same("legacy contacts: the contact's public key", pub, cleo.publicKey)
	sum := sha256.Sum256(pub)
	same("legacy contacts: the contact's SHA-256", sum[:], unhex(lc.Contact.Sha256))
	same("legacy contacts: the contact's private form as type 2",
		must(openType2(lc.Contact.PrivateFormType2, unhex(lc.Contact.PrivateFormKey))),
		append([]byte{format, kemID >> 8, kemID & 0xff}, seed...))
	same("legacy contacts: the contact's 8-word phrase",
		[]byte(strings.Join(phrase(words, lc.Contact.UserID, pub), " ")), []byte(strings.Join(lc.Contact.Phrase, " ")))
	for _, k := range v.Keys {
		if k.Name == lc.Contact.Name && (k.ID == nil || *k.ID != lc.Contact.UserID || k.Seed != lc.Contact.Seed) {
			fail("legacy contacts: the contact isn't hybrid-wrap-v1.json's %s", k.Name)
		}
		if k.Name == lc.Grantor.Name && (k.ID == nil || *k.ID != lc.Grantor.UserID) {
			fail("legacy contacts: the grantor isn't hybrid-wrap-v1.json's %s", k.Name)
		}
	}

	// The second encapsulation to Cleo's key, made again from its randomness.
	var kemInput kemInputFile
	readJSON(filepath.Join(dir, "legacy-contacts-kem-v1.json"), &kemInput)
	if kemInput.Recipient != lc.Contact.Name {
		fail("legacy-contacts-kem-v1.json isn't to the contact's key")
	}
	ss, enc := encapsDerand(cleo.publicKey[3:], unhex(kemInput.Randomness))
	same("legacy-contacts-kem-v1.json: enc from its randomness", enc, unhex(kemInput.Enc))
	same("legacy-contacts-kem-v1.json: shared secret from its randomness", ss, unhex(kemInput.SharedSecret))

	if len(lc.Wraps) != 2 || lc.Wraps[0].When != "confirm" || lc.Wraps[1].When != "key change" {
		fail("legacy contacts: a wrap at confirm, then one after the key change")
	}
	context := []string{lc.EmergencyAccessID, lc.Grantor.UserID, lc.Contact.UserID}
	userKeys := []string{lc.Grantor.UserKeyBefore, lc.Grantor.UserKeyAfter}
	for i, w := range lc.Wraps {
		if w.Purpose != legacyContact || w.Recipient != lc.Contact.Name || strings.Join(w.Context, "\x00") != strings.Join(context, "\x00") {
			fail("legacy contacts: %s isn't Cleo's, for this entry and grantor", w.Name)
		}
		same(w.Name+": the grantor's user key", unhex(w.Key), unhex(userKeys[i]))
		raw, _ := strictBase64(strings.TrimPrefix(w.Wrap, "pq1."))
		if len(raw) != wrapLen || len(w.Wrap) != 2384 {
			fail("%s: a wrap is 1,785 bytes, 2,384 characters", w.Name)
		}
		same(w.Name+": info", info(legacyContact), unhex(w.Info))
		same(w.Name+": aad", aad(raw[:headerLen], w.Context), unhex(w.Aad))
		same(w.Name+": enc", raw[headerLen:headerLen+encLen], unhex(w.Kem.Enc))
		wrapSS, wrapEnc := encapsDerand(cleo.publicKey[3:], unhex(w.Kem.Randomness))
		same(w.Name+": enc from its randomness", wrapEnc, unhex(w.Kem.Enc))
		same(w.Name+": shared secret from its randomness", wrapSS, unhex(w.Kem.SharedSecret))
		key, nonce := hpkeKeyAndNonce(wrapSS, info(legacyContact))
		same(w.Name+": HPKE's key", key, unhex(w.Hpke.Key))
		same(w.Name+": HPKE's base nonce", nonce, unhex(w.Hpke.BaseNonce))
		opened, err := open(w.Wrap, cleo, legacyContact, w.Context)
		if err != nil {
			fail("%s: %v", w.Name, err)
		}
		same(w.Name, opened, unhex(w.Key))
		if serverTakes(w.Wrap, legacyContact, cleo.publicKey) != "" {
			fail("%s: the server wouldn't take it", w.Name)
		}
	}
	same("legacy contacts: the key change's encapsulation is legacy-contacts-kem-v1.json's",
		unhex(lc.Wraps[1].Kem.Enc), unhex(kemInput.Enc))
	if lc.Wraps[0].Kem.Enc == lc.Wraps[1].Kem.Enc {
		fail("legacy contacts: the key change's wrap reuses the confirm's encapsulation")
	}
	for _, w := range v.Wraps {
		if w.Purpose == legacyContact {
			same("legacy contacts: the wrap at confirm is hybrid-wrap-v1.json's", []byte(lc.Wraps[0].Wrap), []byte(w.Wrap))
		}
	}

	// A refusal of the context (another entry, grantor, or contact, or the
	// ids in another form) must carry a valid wrap's exact bytes: one that
	// changed them too would test nothing about the context.
	trueContext := func(context []string) bool {
		for _, w := range lc.Wraps {
			if slices.Equal(context, w.Context) {
				return true
			}
		}
		return false
	}
	validWrap := func(text string) bool {
		for _, w := range lc.Wraps {
			if text == w.Wrap {
				return true
			}
		}
		return false
	}
	contextRefusals := 0
	for _, r := range lc.Refusals {
		if r.RefusedAt == "open" && !trueContext(r.Context) {
			if !validWrap(r.Wrap) {
				fail("legacy contacts: %s: refused for its context, but its bytes aren't a valid wrap's", r.Name)
			}
			contextRefusals++
		}
		me, ok := readers[r.Reader]
		if !ok {
			fail("legacy contacts: %s: no key %q", r.Name, r.Reader)
		}
		_, err := open(r.Wrap, me, legacyContact, r.Context)
		why, isRefusal := err.(refused)
		if !isRefusal {
			fail("legacy contacts: %s: opened", r.Name)
		}
		if why.at != r.RefusedAt {
			fail("legacy contacts: %s: refused at %s, not %s", r.Name, why.at, r.RefusedAt)
		}
		outcome := "damaged"
		if why.at == "format" || why.at == "suite" {
			outcome = "newer"
		}
		if outcome != r.Outcome {
			fail("legacy contacts: %s: %s, not %s", r.Name, outcome, r.Outcome)
		}
		checks++
	}

	for _, c := range lc.ServerChecks {
		got := serverTakes(c.Wrap, legacyContact, cleo.publicKey)
		want := ""
		if c.Refusal != nil {
			want = *c.Refusal
		}
		if (got == "") != c.Taken || got != want {
			fail("legacy contacts: server check %q: %q, not %q", c.Name, got, want)
		}
		checks++
	}
	if contextRefusals == 0 {
		fail("legacy contacts: no refusal of the context")
	}
	fmt.Printf("Legacy contacts: %d wraps, %d refusals (%d of the context), %d server checks.\n",
		len(lc.Wraps), len(lc.Refusals), contextRefusals, len(lc.ServerChecks))
}
