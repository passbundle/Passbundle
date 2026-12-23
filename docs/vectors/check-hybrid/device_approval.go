// Sign-in approvals (DESIGN.md, "Approving a sign-in from another device",
// "Quantum-safe requests"; "Quantum-safe encryption", piece 4): every value in
// device-approval-v2.json and device-signin-v2.json, checked with Go's own
// crypto/hpke under the opening rules in main.go, and HPKE's key schedule
// written here again with crypto/hkdf to check the steps the vectors write
// down. The phrase, the context, and what each side refuses are written here
// from DESIGN.md, not copied from the makers.
package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
)

const signInApproval = 4

type requestKeyJSON struct {
	ID          string `json:"id"`
	Seed        string `json:"seed"`
	PrivateForm string `json:"privateForm"`
	PublicKey   string `json:"publicKey"`
	Sha256      string `json:"sha256"`
}

type kemPartJSON struct {
	Randomness   string `json:"randomness"`
	Enc          string `json:"enc"`
	SharedSecret string `json:"sharedSecret"`
}

type deviceApprovalFile struct {
	Email        string         `json:"email"`
	Request      requestKeyJSON `json:"request"`
	OtherRequest requestKeyJSON `json:"otherRequest"`
	Fingerprints []struct {
		Why             string   `json:"why"`
		Email           string   `json:"email"`
		Key             string   `json:"key"`
		PublicKeySha256 string   `json:"publicKeySha256"`
		Expanded        string   `json:"expanded"`
		Indices         []int    `json:"indices"`
		Words           []string `json:"words"`
		Phrase          string   `json:"phrase"`
	} `json:"fingerprints"`
	Approval struct {
		RequestID string      `json:"requestId"`
		Email     string      `json:"email"`
		Purpose   int         `json:"purpose"`
		Context   []string    `json:"context"`
		UserKey   string      `json:"userKey"`
		Info      string      `json:"info"`
		Aad       string      `json:"aad"`
		Kem       kemPartJSON `json:"kem"`
		Hpke      struct {
			Key       string `json:"key"`
			BaseNonce string `json:"baseNonce"`
		} `json:"hpke"`
		Key string `json:"key"`
	} `json:"approval"`
	RefusedPublicKeys []struct {
		Why       string `json:"why"`
		PublicKey string `json:"publicKey"`
		Server    bool   `json:"server"`
	} `json:"refusedPublicKeys"`
}

type deviceSignInFile struct {
	AccessCode struct {
		Alphabet string `json:"alphabet"`
		Length   int    `json:"length"`
	} `json:"accessCode"`
	Email        string         `json:"email"`
	Request      requestKeyJSON `json:"request"`
	Fingerprints []struct {
		Why    string `json:"why"`
		Email  string `json:"email"`
		Phrase string `json:"phrase"`
	} `json:"fingerprints"`
	Approval struct {
		Purpose int         `json:"purpose"`
		Context []string    `json:"context"`
		UserKey string      `json:"userKey"`
		Kem     kemPartJSON `json:"kem"`
		Key     string      `json:"key"`
	} `json:"approval"`
	Account struct {
		Iv         string `json:"iv"`
		PrivateKey string `json:"privateKey"`
		PublicKey  string `json:"publicKey"`
	} `json:"account"`
	NotTheAccount struct {
		UserKey    string `json:"userKey"`
		PrivateKey string `json:"privateKey"`
	} `json:"notTheAccount"`
	Refused []struct {
		Why       string   `json:"why"`
		Key       string   `json:"key"`
		Context   []string `json:"context"`
		RefusedAt string   `json:"refusedAt"`
		Outcome   string   `json:"outcome"`
	} `json:"refused"`
}

// A request's fingerprint phrase: upstream's computation (SHA-256 of the
// public key, HKDF-Expand-SHA256 under the account's email in lower case to
// 32 bytes, one big-endian number written in base 7,776 from its lowest digit
// up), over the hybrid public key's 1,668 bytes, 5 words joined by hyphens.
// A request lasts 15 minutes, so its phrase keeps 5 words (Q8).
func requestPhrase(words []string, email string, publicKey []byte) (expanded []byte, indices []int, phrase []string) {
	sum := sha256.Sum256(publicKey)
	expanded = must(hkdf.Expand(sha256.New, sum[:], strings.ToLower(email), 32))
	n := new(big.Int).SetBytes(expanded)
	base := big.NewInt(int64(len(words)))
	for range 5 {
		mod := new(big.Int)
		n.DivMod(n, base, mod)
		indices = append(indices, int(mod.Int64()))
		phrase = append(phrase, words[mod.Int64()])
	}
	return expanded, indices, phrase
}

// The email as a sign-in approval's context names it: trimmed and in lower
// case. (The phrase is upstream's: the email in lower case.)
func contextEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// HPKE's key schedule (RFC 9180, 5.1), base mode, for MLKEM1024-P384,
// HKDF-SHA384, AES-256-GCM, written with crypto/hkdf apart from crypto/hpke:
// the AEAD key and the base nonce.
func approvalKeySchedule(sharedSecret, info []byte) (key, nonce []byte) {
	suiteID := []byte("HPKE\x00\x51\x00\x02\x00\x02")
	labeled := func(label string, rest []byte) []byte {
		return slices.Concat([]byte("HPKE-v1"), suiteID, []byte(label), rest)
	}
	extract := func(salt []byte, label string, ikm []byte) []byte {
		return must(hkdf.Extract(sha512.New384, labeled(label, ikm), salt))
	}
	expand := func(prk []byte, label string, info []byte, length int) []byte {
		l := binary.BigEndian.AppendUint16(nil, uint16(length))
		return must(hkdf.Expand(sha512.New384, prk, string(slices.Concat(l, labeled(label, info))), length))
	}
	context := slices.Concat([]byte{0}, extract(nil, "psk_id_hash", nil), extract(nil, "info_hash", info))
	secret := extract(sharedSecret, "secret", nil)
	return expand(secret, "key", context, 32), expand(secret, "base_nonce", context, 12)
}

// What an approving device takes as a request's public key: the server's
// form, and both halves keys (ML-KEM's input check, a P-384 point on the
// curve, uncompressed).
func approvingDeviceTakes(text string) bool {
	if !publicKeyForm(text) {
		return false
	}
	b, _ := strictBase64(text)
	_, err := kem.NewPublicKey(b[3:])
	return err == nil
}

// The request's key from its seed: its public key and hash as written, in the
// server's form.
func checkRequestKey(what string, k requestKeyJSON) reader {
	me := readerFromSeed(unhex(k.Seed))
	pub, ok := strictBase64(k.PublicKey)
	if !ok {
		fail("%s: its public key isn't base64", what)
	}
	same(what+": public key from its seed", pub, me.publicKey)
	sum := sha256.Sum256(pub)
	same(what+": SHA-256", sum[:], unhex(k.Sha256))
	if !approvingDeviceTakes(k.PublicKey) {
		fail("%s: an approving device would refuse its key", what)
	}
	if k.PrivateForm != "" {
		same(what+": private form", unhex(k.PrivateForm), append([]byte{format, kemID >> 8, kemID & 0xff}, unhex(k.Seed)...))
	}
	return me
}

// An approval: purpose 4, made from its randomness, opened by the request.
func checkApproval(what string, me reader, purpose int, context []string, part kemPartJSON, wrap string, userKey []byte) []byte {
	if purpose != signInApproval {
		fail("%s: purpose %d, not 4", what, purpose)
	}
	raw, ok := strictBase64(strings.TrimPrefix(wrap, "pq1."))
	if !ok || len(raw) != wrapLen || len(wrap) != 2384 {
		fail("%s: a wrap is 1,785 bytes, 2,384 characters", what)
	}
	same(what+": enc", raw[headerLen:headerLen+encLen], unhex(part.Enc))
	ss, enc := encapsDerand(me.publicKey[3:], unhex(part.Randomness))
	same(what+": enc from its randomness", enc, unhex(part.Enc))
	same(what+": shared secret from its randomness", ss, unhex(part.SharedSecret))
	key, err := open(wrap, me, signInApproval, context)
	if err != nil {
		fail("%s: %v", what, err)
	}
	same(what+": the user key", key, userKey)
	return raw
}

func checkDeviceApproval(dir string, words []string, v vectorsFile) {
	var a deviceApprovalFile
	readJSON(filepath.Join(dir, "device-approval-v2.json"), &a)
	// A sign-in approval's context names the account's email trimmed and in
	// lower case (DESIGN.md, "Formats", purpose 4).
	if a.Email != contextEmail(a.Email) {
		fail("device approval: the account's email isn't trimmed and in lower case")
	}
	request := checkRequestKey("device approval: the request", a.Request)
	other := checkRequestKey("device approval: the other request", a.OtherRequest)
	if a.Request.ID == a.OtherRequest.ID || bytes.Equal(request.publicKey, other.publicKey) {
		fail("device approval: the two requests are one")
	}
	for _, k := range v.Keys {
		if k.Name == "request" {
			same("device approval: the request's key is hybrid-wrap-v1.json's sign-in request key", []byte(k.PublicKey), []byte(a.Request.PublicKey))
		}
	}

	keys := map[string][]byte{"request": request.publicKey, "otherRequest": other.publicKey}
	for _, f := range a.Fingerprints {
		pub, ok := keys[f.Key]
		if !ok {
			fail("device approval: %s: no key %q", f.Why, f.Key)
		}
		sum := sha256.Sum256(pub)
		same("device approval: "+f.Why+": the key's hash", sum[:], unhex(f.PublicKeySha256))
		expanded, indices, phrase := requestPhrase(words, f.Email, pub)
		same("device approval: "+f.Why+": expanded", expanded, unhex(f.Expanded))
		if !slices.Equal(indices, f.Indices) || !slices.Equal(phrase, f.Words) || strings.Join(phrase, "-") != f.Phrase {
			fail("device approval: %s: the phrase is %s, not %s", f.Why, strings.Join(phrase, "-"), f.Phrase)
		}
		checks++
	}
	byWhy := func(why string) string {
		for _, f := range a.Fingerprints {
			if strings.HasPrefix(f.Why, why) {
				return f.Phrase
			}
		}
		fail("device approval: no phrase for %q", why)
		return ""
	}
	if byWhy("the account and") != byWhy("the same email typed") || byWhy("the account and") == byWhy("another account") ||
		byWhy("the account and") == byWhy("another request") {
		fail("device approval: the phrases don't differ only where they should")
	}

	ap := a.Approval
	if ap.RequestID != a.Request.ID || ap.Email != a.Email || !slices.Equal(ap.Context, []string{a.Request.ID, a.Email}) {
		fail("device approval: the context isn't the request's id and the account's email")
	}
	raw := checkApproval("device approval: the approval", request, ap.Purpose, ap.Context, ap.Kem, ap.Key, unhex(ap.UserKey))
	same("device approval: info", info(signInApproval), unhex(ap.Info))
	same("device approval: aad", aad(raw[:headerLen], ap.Context), unhex(ap.Aad))
	key, nonce := approvalKeySchedule(unhex(ap.Kem.SharedSecret), info(signInApproval))
	same("device approval: HPKE's key", key, unhex(ap.Hpke.Key))
	same("device approval: HPKE's base nonce", nonce, unhex(ap.Hpke.BaseNonce))
	if _, err := open(ap.Key, other, signInApproval, ap.Context); err == nil {
		fail("device approval: the other request opened the approval")
	}
	checks++

	if len(a.RefusedPublicKeys) == 0 {
		fail("device approval: no public keys to refuse")
	}
	for _, r := range a.RefusedPublicKeys {
		if approvingDeviceTakes(r.PublicKey) {
			fail("device approval: %s: an approving device would take it", r.Why)
		}
		if serverRefuses := !publicKeyForm(r.PublicKey); serverRefuses != r.Server {
			fail("device approval: %s: the server's form check refuses it: %v, not %v", r.Why, serverRefuses, r.Server)
		}
		checks++
	}

	checkDeviceSignIn(dir, words, a, other)
}

func checkDeviceSignIn(dir string, words []string, a deviceApprovalFile, approvalsOther reader) {
	var s deviceSignInFile
	readJSON(filepath.Join(dir, "device-signin-v2.json"), &s)

	// The access code: 25 characters of 57, none a look-alike, none that
	// changes in an address.
	alphabet := s.AccessCode.Alphabet
	if s.AccessCode.Length != 25 || len(alphabet) != 57 || strings.ContainsAny(alphabet, "IOl01#/%+=&?") {
		fail("device sign-in: the access code isn't 25 of upstream's 57 letters and digits")
	}
	for _, c := range alphabet {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '2' && c <= '9') || strings.Count(alphabet, string(c)) != 1 {
			fail("device sign-in: %q in the access code's letters", c)
		}
	}
	checks++

	me := checkRequestKey("device sign-in: the request", s.Request)
	if s.Request.PrivateForm == "" {
		fail("device sign-in: the request has no private form")
	}
	// This request is device-approval-v2.json's other request, and that file's
	// own request is the other request here.
	same("device sign-in: the request is device-approval-v2.json's other request", me.publicKey, approvalsOther.publicKey)
	if s.Request.ID != a.OtherRequest.ID || s.Email != a.Email || s.Email != contextEmail(s.Email) {
		fail("device sign-in: the request's id or the email isn't device-approval-v2.json's")
	}

	for _, f := range s.Fingerprints {
		_, _, phrase := requestPhrase(words, f.Email, me.publicKey)
		if strings.Join(phrase, "-") != f.Phrase {
			fail("device sign-in: %s: the phrase is %s, not %s", f.Why, strings.Join(phrase, "-"), f.Phrase)
		}
		checks++
	}

	ap := s.Approval
	if !slices.Equal(ap.Context, []string{s.Request.ID, s.Email}) {
		fail("device sign-in: the context isn't the request's id and the account's email")
	}
	userKey := unhex(ap.UserKey)
	checkApproval("device sign-in: the approval", me, ap.Purpose, ap.Context, ap.Kem, ap.Key, userKey)

	// The user key opens the account's private key, an RSA key whose public
	// key is the account's; another account's answer doesn't open with it.
	der, err := openType2(s.Account.PrivateKey, userKey)
	if err != nil {
		fail("device sign-in: the user key doesn't open the account's private key: %v", err)
	}
	iv, _, _, _ := type2Parts(s.Account.PrivateKey)
	same("device sign-in: the account's IV", iv, must(base64.StdEncoding.DecodeString(s.Account.Iv)))
	private, ok := must(x509.ParsePKCS8PrivateKey(der)).(*rsa.PrivateKey)
	if !ok {
		fail("device sign-in: the account's private key isn't RSA")
	}
	same("device sign-in: the account's public key", must(x509.MarshalPKIXPublicKey(&private.PublicKey)), must(base64.StdEncoding.DecodeString(s.Account.PublicKey)))
	if _, err := openType2(s.NotTheAccount.PrivateKey, userKey); err == nil {
		fail("device sign-in: the approval's user key opened another account's private key")
	}
	same("device sign-in: another account's private key", must(openType2(s.NotTheAccount.PrivateKey, unhex(s.NotTheAccount.UserKey))), der)

	if len(s.Refused) == 0 {
		fail("device sign-in: no approvals to refuse")
	}
	for _, r := range s.Refused {
		context := ap.Context
		if r.Context != nil {
			context = r.Context
		}
		_, err := open(r.Key, me, signInApproval, context)
		var why refused
		if !errors.As(err, &why) {
			fail("device sign-in: %s: opened", r.Why)
		}
		if why.at != r.RefusedAt {
			fail("device sign-in: %s: refused at %s, not %s", r.Why, why.at, r.RefusedAt)
		}
		outcome := "damaged"
		if why.at == "format" || why.at == "suite" {
			outcome = "newer"
		}
		if outcome != r.Outcome {
			fail("device sign-in: %s: %s, not %s", r.Why, outcome, r.Outcome)
		}
		checks++
	}
	fmt.Printf("Sign-in approvals: device-approval-v2.json and device-signin-v2.json checked.\n")
}
