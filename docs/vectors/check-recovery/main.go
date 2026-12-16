// The independent checker for getting back into a personal account
// (DESIGN.md, "Getting back into a personal account"): Go's own standard
// library (crypto/hkdf, crypto/hpke, crypto/mlkem, crypto/aes, crypto/hmac,
// crypto/sha256), written by other people than the vector makers' Node and
// our implementations (the core's Rust, the web clients' TypeScript, and the
// server's Rust). Every rule it applies is written here again from
// DESIGN.md, not copied from the makers.
//
//	go run . <docs/vectors> <eff-large.txt>
//
// checks every value in recovery-code-v1.json (the words made from random
// bytes, typed forms read back or refused, the proof, its hash, the key and
// the wrap of the user key, the user key's signing key and its signed
// challenges, a biometric reset's signature, and the two-step recovery
// code's hash) and in
// recovery-helpers-v1.json (the hybrid keys from their seeds, each entry's
// helper half opened with crypto/hpke and made again from its randomness,
// the sealed server half and approval key, the recovery key, the key wrap,
// both pins, the two bound comparisons and their six-digit numbers, the
// approval MACs, the hand-off, the user key recovered and checked against
// the bound key hash, a key change, a replaced helper key, each device's
// order rules, what must be refused, and the forms the server takes).
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	format    = 1
	kemID     = 0x0051
	kdfID     = 0x0002
	aeadID    = 0x0002
	wrapLen   = 1785
	headerLen = 40
	encLen    = 1665
	label     = "MLKEM1024-P384"
)

var purposes = map[int]string{
	1: "organization key",
	2: "account recovery",
	3: "legacy contact",
	4: "sign-in approval",
	5: "agent session",
	6: "trusted device",
	7: "recovery helper",
	8: "recovery hand-off",
}

var (
	kem      = hpke.MLKEM1024P384()
	kdf      = hpke.HKDFSHA384()
	aead     = hpke.AES256GCM()
	checks   = 0
	base64Re = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "check-recovery <docs/vectors> <eff-large.txt>")
		os.Exit(2)
	}
	checkCode(os.Args[1], os.Args[2])
	checkHelpers(os.Args[1])
	fmt.Printf("Every value checked with %s's standard library: %d checks.\n", runtime.Version(), checks)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fail("not hex: %q", s)
	}
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		fail("%v", err)
	}
	return v
}

func must2(a, b []byte, err error) ([]byte, []byte) {
	if err != nil {
		fail("%v", err)
	}
	return a, b
}

func same(what string, got, want []byte) {
	if !bytes.Equal(got, want) {
		fail("%s: got %x, want %x", what, got, want)
	}
	checks++
}

func sameText(what, got, want string) {
	if got != want {
		fail("%s: got %q, want %q", what, got, want)
	}
	checks++
}

func readJSON(path string, v any) {
	data := must(os.ReadFile(path))
	if err := json.Unmarshal(data, v); err != nil {
		fail("%s: %v", path, err)
	}
}

func sum(b ...[]byte) []byte {
	h := sha256.New()
	for _, p := range b {
		h.Write(p)
	}
	return h.Sum(nil)
}

// strictBase64 is standard base64 with padding and nothing else: Go's
// decoder would skip line breaks, so the alphabet is checked first, and the
// bytes must encode back to the same text.
func strictBase64(s string) ([]byte, bool) {
	if len(s)%4 != 0 || !base64Re.MatchString(s) {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func mustB64(what, s string) []byte {
	b, ok := strictBase64(s)
	if !ok {
		fail("%s isn't standard base64", what)
	}
	return b
}

// Type 2: AES-256-CBC with PKCS#7 padding under the key's first 32 bytes,
// then HMAC-SHA256 over the IV and the ciphertext under its last 32.
func makeType2(key, iv, plaintext []byte) string {
	pad := 16 - len(plaintext)%16
	padded := append(append([]byte{}, plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(must(aes.NewCipher(key[:32])), iv).CryptBlocks(ct, padded)
	m := hmac.New(sha256.New, key[32:])
	m.Write(iv)
	m.Write(ct)
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(m.Sum(nil))
}

func type2Parts(text string) (iv, ct, mac []byte, ok bool) {
	rest, found := strings.CutPrefix(text, "2.")
	parts := strings.Split(rest, "|")
	if !found || len(parts) != 3 {
		return nil, nil, nil, false
	}
	var a, b, c bool
	iv, a = strictBase64(parts[0])
	ct, b = strictBase64(parts[1])
	mac, c = strictBase64(parts[2])
	if !a || !b || !c || len(iv) != 16 || len(mac) != 32 || len(ct) == 0 || len(ct)%16 != 0 {
		return nil, nil, nil, false
	}
	return iv, ct, mac, true
}

var errMAC = errors.New("its MAC doesn't check out")

func openType2(text string, key []byte) ([]byte, error) {
	iv, ct, mac, ok := type2Parts(text)
	if !ok || len(key) != 64 {
		return nil, errors.New("not a type 2 string")
	}
	m := hmac.New(sha256.New, key[32:])
	m.Write(iv)
	m.Write(ct)
	if !hmac.Equal(m.Sum(nil), mac) {
		return nil, errMAC
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(must(aes.NewCipher(key[:32])), iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > 16 || !bytes.Equal(out[len(out)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("bad padding")
	}
	return out[:len(out)-pad], nil
}

// AES-256-GCM sealed values, as the server keeps them: "v2." and the base64
// of the 12-byte nonce, the ciphertext, and the tag.
func sealGCM(key, nonce, ad, plaintext []byte) string {
	g := must(cipher.NewGCM(must(aes.NewCipher(key))))
	return "v2." + b64(append(append([]byte{}, nonce...), g.Seal(nil, nonce, plaintext, ad)...))
}

func openGCM(key, ad []byte, sealed string) ([]byte, bool) {
	rest, found := strings.CutPrefix(sealed, "v2.")
	raw, ok := strictBase64(rest)
	if !found || !ok || len(raw) < 12+16 {
		return nil, false
	}
	g := must(cipher.NewGCM(must(aes.NewCipher(key))))
	out, err := g.Open(nil, raw[:12], raw[12:], ad)
	return out, err == nil
}

// The recovery code.

type form struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Valid bool   `json:"valid"`
}

type codeWordList struct {
	Words   int `json:"words"`
	PerCode int `json:"perCode"`
	Limit   int `json:"limit"`
}

type codeDerivation struct {
	Salt           string `json:"salt"`
	ProofInfo      string `json:"proofInfo"`
	ProofBytes     int    `json:"proofBytes"`
	WrapInfo       string `json:"wrapInfo"`
	WrapKeyBytes   int    `json:"wrapKeyBytes"`
	SigningSalt    string `json:"signingSalt"`
	ProofLabel     string `json:"proofLabel"`
	ValuesLabel    string `json:"valuesLabel"`
	BiometricLabel string `json:"biometricLabel"`
	TwoStepLabel   string `json:"twoStepLabel"`
}

type take struct {
	Value    int  `json:"value"`
	Accepted bool `json:"accepted"`
	Index    *int `json:"index"`
}

type generation struct {
	Name       string   `json:"name"`
	Randomness string   `json:"randomness"`
	Takes      []take   `json:"takes"`
	Words      []string `json:"words"`
	Code       string   `json:"code"`
}

type typedForm struct {
	Name      string `json:"name"`
	Typed     string `json:"typed"`
	Canonical string `json:"canonical"`
	RefusedAt string `json:"refusedAt"`
	Position  int    `json:"position"`
	Count     *int   `json:"count"`
}

type recoveryCode struct {
	Name      string `json:"name"`
	Code      string `json:"code"`
	Canonical string `json:"canonical"`
	UserID    string `json:"userId"`
	UserKey   string `json:"userKey"`
	Ikm       string `json:"ikm"`
	Prk       string `json:"prk"`
	Proof     string `json:"proof"`
	ProofHash string `json:"proofHash"`
	WrapKey   string `json:"wrapKey"`
	IV        string `json:"iv"`
	Wrap      string `json:"wrap"`
}

type wrongKey struct {
	Name      string `json:"name"`
	Wrap      string `json:"wrap"`
	WrapKey   string `json:"wrapKey"`
	RefusedAt string `json:"refusedAt"`
}

type codeForms struct {
	Proofs []form `json:"proofs"`
	Wraps  []form `json:"wraps"`
}

type signingKey struct {
	Name      string `json:"name"`
	UserID    string `json:"userId"`
	UserKey   string `json:"userKey"`
	Okm       string `json:"okm"`
	D         string `json:"d"`
	PublicKey string `json:"publicKey"`
}

type newValues struct {
	RequestID             string `json:"requestId"`
	MasterPasswordHash    string `json:"masterPasswordHash"`
	Key                   string `json:"key"`
	Kdf                   string `json:"kdf"`
	RecoveryCodeProofHash string `json:"recoveryCodeProofHash"`
	RecoveryCodeWrap      string `json:"recoveryCodeWrap"`
	HelperHalfWrap        string `json:"helperHalfWrap"`
	ServerHalf            string `json:"serverHalf"`
	ApprovalKey           string `json:"approvalKey"`
	KeyWrap               string `json:"keyWrap"`
}

type signedChallenge struct {
	Name       string     `json:"name"`
	SigningKey string     `json:"signingKey"`
	UserID     string     `json:"userId"`
	Purpose    string     `json:"purpose"`
	Challenge  string     `json:"challenge"`
	Values     *newValues `json:"values"`
	Hash       string     `json:"hash"`
	Message    string     `json:"message"`
	Signature  string     `json:"signature"`
}

type signatureRefusal struct {
	Name       string `json:"name"`
	Signature  string `json:"signature"`
	Purpose    string `json:"purpose"`
	Challenge  string `json:"challenge"`
	Hash       string `json:"hash"`
	SigningKey string `json:"signingKey"`
	UserID     string `json:"userId"`
}

type biometricRefusal struct {
	Name      string `json:"name"`
	UserID    string `json:"userId"`
	DeviceID  string `json:"deviceId"`
	Challenge string `json:"challenge"`
	Hash      string `json:"hash"`
	Signature string `json:"signature"`
}

type biometricVectors struct {
	PrivateKey string             `json:"privateKey"`
	PublicKey  string             `json:"publicKey"`
	UserID     string             `json:"userId"`
	DeviceID   string             `json:"deviceId"`
	Challenge  string             `json:"challenge"`
	Values     newValues          `json:"values"`
	Hash       string             `json:"hash"`
	Message    string             `json:"message"`
	Signature  string             `json:"signature"`
	Refusals   []biometricRefusal `json:"refusals"`
}

type publicKeyForms struct {
	SigningKeys   []form `json:"signingKeys"`
	BiometricKeys []form `json:"biometricKeys"`
}

type twoStepCode struct {
	Name      string `json:"name"`
	Typed     string `json:"typed"`
	Canonical string `json:"canonical"`
	Stored    string `json:"stored"`
}

type twoStepRefusal struct {
	Name      string `json:"name"`
	Typed     string `json:"typed"`
	RefusedAt string `json:"refusedAt"`
}

type twoStepVectors struct {
	Codes   []twoStepCode    `json:"codes"`
	Other   twoStepCode      `json:"other"`
	Refused []twoStepRefusal `json:"refused"`
}

type codeFile struct {
	Version           int                `json:"version"`
	WordList          codeWordList       `json:"wordList"`
	Derivation        codeDerivation     `json:"derivation"`
	Generation        []generation       `json:"generation"`
	Typed             []typedForm        `json:"typed"`
	Codes             []recoveryCode     `json:"codes"`
	WrongKeys         []wrongKey         `json:"wrongKeys"`
	Forms             codeForms          `json:"forms"`
	SigningKeys       []signingKey       `json:"signingKeys"`
	Challenges        []signedChallenge  `json:"challenges"`
	SignatureRefusals []signatureRefusal `json:"signatureRefusals"`
	Biometric         biometricVectors   `json:"biometric"`
	PublicKeyForms    publicKeyForms     `json:"publicKeyForms"`
	TwoStep           twoStepVectors     `json:"twoStep"`
}

// Words from random bytes: each 2 bytes, big-endian, below 62,208 picks the
// word at its remainder by 7,776; anything at or above it is dropped.
func wordsFrom(words []string, randomness []byte, limit int) (values []int, accepted []bool, out []string) {
	for i := 0; i+1 < len(randomness) && len(out) < 12; i += 2 {
		v := int(binary.BigEndian.Uint16(randomness[i:]))
		values = append(values, v)
		accepted = append(accepted, v < limit)
		if v < limit {
			out = append(out, words[v%len(words)])
		}
	}
	return
}

// A two-step recovery code, as DESIGN.md recognizes one: with every space,
// tab, line feed, carriage return, and hyphen taken out, exactly 32
// characters, each A to Z, a to z, or 2 to 7.
func isTwoStepCode(typed string) bool {
	n := 0
	for i := 0; i < len(typed); i++ {
		c := typed[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '-':
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'):
			n++
		default:
			return false
		}
	}
	return n == 32
}

// What a person typed, read back byte by byte as DESIGN.md says: any byte
// above 0x7f (so any character outside ASCII) is refused; a two-step code is
// recognized; letters are lowercased; words are runs of a to z and hyphens,
// and every other byte separates them; each word must be on the list, and
// there must be 12.
func readTyped(set map[string]bool, typed string) (canonical, refusedAt string, position, count int) {
	for i := 0; i < len(typed); i++ {
		if typed[i] > 0x7f {
			return "", "character", 0, 0
		}
	}
	if isTwoStepCode(typed) {
		return "", "two-step code", 0, 0
	}
	tokens := []string{}
	var cur []byte
	for i := 0; i < len(typed); i++ {
		c := typed[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || c == '-' {
			cur = append(cur, c)
			continue
		}
		if len(cur) > 0 {
			tokens = append(tokens, string(cur))
			cur = nil
		}
	}
	if len(cur) > 0 {
		tokens = append(tokens, string(cur))
	}
	for i, t := range tokens {
		if !set[t] {
			return "", "word", i + 1, 0
		}
	}
	if len(tokens) != 12 {
		return "", "count", 0, len(tokens)
	}
	return strings.Join(tokens, " "), "", 0, 0
}

// The two-step recovery code's canonical form: spaces, tabs, line feeds,
// carriage returns, and hyphens out, letters lowercased; then 32 characters
// of a to z and 2 to 7, or it's refused.
func twoStepCanonical(typed string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r', '-':
			return -1
		}
		return r
	}, typed))
}

func twoStepForm(canonical string) bool {
	if len(canonical) != 32 {
		return false
	}
	for i := 0; i < len(canonical); i++ {
		c := canonical[i]
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return false
		}
	}
	return true
}

// A recovery code's wrap as the server takes it: a type 2 string of a
// 64-byte key, so an 80-byte ciphertext.
func wrapForm(text string) bool {
	_, ct, _, ok := type2Parts(text)
	return ok && len(ct) == 80
}

func checkCode(dir, wordList string) {
	words := strings.Split(strings.TrimSpace(string(must(os.ReadFile(wordList)))), "\n")
	if len(words) != 7776 {
		fail("EFF's long list has 7,776 words, not %d", len(words))
	}
	set := map[string]bool{}
	for _, w := range words {
		set[w] = true
	}
	var v codeFile
	readJSON(filepath.Join(dir, "recovery-code-v1.json"), &v)
	if v.Version != 1 || v.WordList.Words != 7776 || v.WordList.PerCode != 12 || v.WordList.Limit != 7776*8 {
		fail("recovery code: version 1, 12 words of 7,776, below 62,208")
	}
	d := v.Derivation
	if d.Salt != "passbundle recovery code v1" || d.ProofInfo != "proof" || d.ProofBytes != 32 || d.WrapInfo != "wrap" ||
		d.WrapKeyBytes != 64 || d.SigningSalt != "passbundle user key signing key v1" || d.ProofLabel != "passbundle user key proof v1" ||
		d.ValuesLabel != "passbundle new master password v1" || d.BiometricLabel != "passbundle biometric reset v1" ||
		d.TwoStepLabel != "passbundle two-step recovery code v1" {
		fail("recovery code: the derivation's labels and sizes")
	}

	for _, g := range v.Generation {
		values, accepted, out := wordsFrom(words, unhex(g.Randomness), v.WordList.Limit)
		if len(values) != len(g.Takes) {
			fail("%s: %d values read, not %d", g.Name, len(values), len(g.Takes))
		}
		for i, t := range g.Takes {
			if t.Value != values[i] || t.Accepted != accepted[i] || (t.Accepted && (t.Index == nil || *t.Index != values[i]%7776)) {
				fail("%s: value %d", g.Name, i)
			}
		}
		sameText(g.Name, strings.Join(out, " "), strings.Join(g.Words, " "))
		sameText(g.Name+": the code", g.Code, strings.Join(out, " "))
	}

	for _, t := range v.Typed {
		canonical, at, position, count := readTyped(set, t.Typed)
		sameText(t.Name+": canonical", canonical, t.Canonical)
		sameText(t.Name+": refused at", at, t.RefusedAt)
		if at == "word" && position != t.Position {
			fail("%s: refused at word %d, not %d", t.Name, position, t.Position)
		}
		if at == "count" && (t.Count == nil || *t.Count != count) {
			fail("%s: %d words", t.Name, count)
		}
	}

	salt := []byte(d.Salt)
	for _, c := range v.Codes {
		canonical, at, _, _ := readTyped(set, c.Code)
		if at != "" || canonical != c.Code || c.Canonical != c.Code {
			fail("%s: the code isn't in its canonical form", c.Name)
		}
		ikm := []byte(c.Code)
		same(c.Name+": ikm", ikm, unhex(c.Ikm))
		prk := must(hkdf.Extract(sha256.New, ikm, salt))
		same(c.Name+": prk", prk, unhex(c.Prk))
		proof := must(hkdf.Expand(sha256.New, prk, d.ProofInfo, 32))
		same(c.Name+": proof", proof, mustB64(c.Name+"'s proof", c.Proof))
		same(c.Name+": proof's hash", sum(proof), mustB64(c.Name+"'s proof hash", c.ProofHash))
		wrapKey := must(hkdf.Key(sha256.New, ikm, salt, d.WrapInfo, 64))
		same(c.Name+": wrap key", wrapKey, unhex(c.WrapKey))
		userKey := unhex(c.UserKey)
		same(c.Name+": the wrap opens to the user key", must(openType2(c.Wrap, wrapKey)), userKey)
		sameText(c.Name+": the wrap made again", makeType2(wrapKey, unhex(c.IV), userKey), c.Wrap)
		if !wrapForm(c.Wrap) {
			fail("%s: the wrap isn't in the form the server takes", c.Name)
		}
	}
	for _, r := range v.WrongKeys {
		_, err := openType2(r.Wrap, unhex(r.WrapKey))
		if r.RefusedAt != "mac" || !errors.Is(err, errMAC) {
			fail("%s: not refused at its MAC", r.Name)
		}
		checks++
	}
	for _, f := range v.Forms.Proofs {
		b, ok := strictBase64(f.Value)
		if (ok && len(b) == 32) != f.Valid {
			fail("proof form %q", f.Name)
		}
		checks++
	}
	for _, f := range v.Forms.Wraps {
		if wrapForm(f.Value) != f.Valid {
			fail("wrap form %q", f.Name)
		}
		checks++
	}

	// The user key's signing key: d from HKDF-SHA256 of the user key, 56
	// bytes, modulo (n - 1), plus 1, on P-384 (FIPS 186-5, A.2.1); its public
	// key from crypto/ecdh; each signature over a challenge and the values'
	// hash verified with crypto/ecdsa.
	n384 := elliptic.P384().Params().N
	publicKeys := map[string][]byte{}
	for _, k := range v.SigningKeys {
		okm := must(hkdf.Key(sha256.New, unhex(k.UserKey), []byte(d.SigningSalt), k.UserID, 56))
		same(k.Name+" signing key's HKDF output", okm, unhex(k.Okm))
		dInt := new(big.Int).SetBytes(okm)
		dInt.Mod(dInt, new(big.Int).Sub(n384, big.NewInt(1)))
		dInt.Add(dInt, big.NewInt(1))
		dBytes := dInt.FillBytes(make([]byte, 48))
		same(k.Name+" signing key", dBytes, unhex(k.D))
		pub := must(ecdh.P384().NewPrivateKey(dBytes)).PublicKey().Bytes()
		same(k.Name+" signing key's public key", pub, mustB64(k.Name+"'s public key", k.PublicKey))
		publicKeys[k.Name] = pub
	}
	// The values' hash: the label, then each value as sent, each followed by
	// a zero byte, empty where the request sends none.
	valuesHash := func(n newValues) []byte {
		out := []byte(d.ValuesLabel + "\x00")
		fields := []string{n.RequestID, n.MasterPasswordHash, n.Key, n.Kdf, n.RecoveryCodeProofHash, n.RecoveryCodeWrap, n.HelperHalfWrap, n.ServerHalf, n.ApprovalKey, n.KeyWrap}
		for _, f := range fields {
			out = append(out, f+"\x00"...)
		}
		return sum(out)
	}
	proofMessage := func(purpose, userID string, challenge, hash []byte) []byte {
		out := append([]byte(d.ProofLabel+"\x00"+purpose+"\x00"+userID+"\x00"), challenge...)
		return append(out, hash...)
	}
	for _, c := range v.Challenges {
		var hash []byte
		switch c.Purpose {
		case "register":
			if c.Values != nil {
				fail("%s: registering binds the new key, not new values", c.Name)
			}
			hash = sum(publicKeys[c.SigningKey])
		case "finish", "without-current":
			if c.Values == nil {
				fail("%s: no new values", c.Name)
			}
			hash = valuesHash(*c.Values)
		default:
			fail("%s: purpose %q", c.Name, c.Purpose)
		}
		same(c.Name+": the values' hash", hash, unhex(c.Hash))
		challenge := mustB64(c.Name+"'s challenge", c.Challenge)
		if len(challenge) != 32 {
			fail("%s: a challenge is 32 bytes", c.Name)
		}
		message := proofMessage(c.Purpose, c.UserID, challenge, hash)
		same(c.Name+": the message", message, unhex(c.Message))
		if !verifyECDSA(elliptic.P384(), publicKeys[c.SigningKey], sha384(message), mustB64(c.Name+"'s signature", c.Signature)) {
			fail("%s: the signature doesn't verify", c.Name)
		}
		checks++
	}
	for _, r := range v.SignatureRefusals {
		message := proofMessage(r.Purpose, r.UserID, mustB64(r.Name+"'s challenge", r.Challenge), unhex(r.Hash))
		if verifyECDSA(elliptic.P384(), publicKeys[r.SigningKey], sha384(message), mustB64(r.Name+"'s signature", r.Signature)) {
			fail("%s: verifies", r.Name)
		}
		checks++
	}

	// A reset at once from a device's biometrics: ECDSA P-256 with SHA-256,
	// over the challenge and the values' hash.
	bio := v.Biometric
	bioPub := must(ecdh.P256().NewPrivateKey(unhex(bio.PrivateKey))).PublicKey().Bytes()
	same("the biometric key's public key", bioPub, mustB64("biometric public key", bio.PublicKey))
	same("the biometric reset's values' hash", valuesHash(bio.Values), unhex(bio.Hash))
	bioMessage := func(userID, deviceID string, challenge, hash []byte) []byte {
		out := append([]byte(d.BiometricLabel+"\x00"+userID+"\x00"+deviceID+"\x00"), challenge...)
		return append(out, hash...)
	}
	message := bioMessage(bio.UserID, bio.DeviceID, mustB64("biometric challenge", bio.Challenge), unhex(bio.Hash))
	same("the biometric message", message, unhex(bio.Message))
	digest := sha256.Sum256(message)
	if !verifyECDSA(elliptic.P256(), bioPub, digest[:], mustB64("biometric signature", bio.Signature)) {
		fail("the biometric signature doesn't verify")
	}
	checks++
	for _, r := range bio.Refusals {
		digest := sha256.Sum256(bioMessage(r.UserID, r.DeviceID, mustB64(r.Name+"'s challenge", r.Challenge), unhex(r.Hash)))
		if verifyECDSA(elliptic.P256(), bioPub, digest[:], mustB64(r.Name+"'s signature", r.Signature)) {
			fail("biometric: %s: verifies", r.Name)
		}
		checks++
	}

	// The forms of public key the server takes: uncompressed and on the curve.
	for _, f := range v.PublicKeyForms.SigningKeys {
		if publicKeyForm(elliptic.P384(), f.Value) != f.Valid {
			fail("signing key form %q", f.Name)
		}
		checks++
	}
	for _, f := range v.PublicKeyForms.BiometricKeys {
		if publicKeyForm(elliptic.P256(), f.Value) != f.Valid {
			fail("biometric key form %q", f.Name)
		}
		checks++
	}

	twoStepHash := func(canonical string) string {
		return "h1." + b64(sum([]byte(d.TwoStepLabel), []byte{0}, []byte(canonical)))
	}
	for _, c := range v.TwoStep.Codes {
		canonical := twoStepCanonical(c.Typed)
		if !twoStepForm(canonical) {
			fail("%s: not a two-step code's form", c.Name)
		}
		sameText(c.Name+": canonical", canonical, c.Canonical)
		sameText(c.Name+": stored", twoStepHash(canonical), c.Stored)
		sameText(c.Name+": one hash for every typed form", c.Stored, v.TwoStep.Codes[0].Stored)
	}
	other := twoStepHash(twoStepCanonical(v.TwoStep.Other.Typed))
	sameText("another two-step code", other, v.TwoStep.Other.Stored)
	if other == v.TwoStep.Codes[0].Stored {
		fail("two two-step codes, one hash")
	}
	for _, r := range v.TwoStep.Refused {
		if r.RefusedAt != "form" || twoStepForm(twoStepCanonical(r.Typed)) {
			fail("%s: a two-step code's form", r.Name)
		}
		checks++
	}
}

func sha384(b []byte) []byte {
	h := sha512.Sum384(b)
	return h[:]
}

// verifyECDSA checks an r-then-s signature (each the curve's size) over a
// digest with an uncompressed public key, which crypto/ecdsa parses and
// checks is on the curve.
func verifyECDSA(curve elliptic.Curve, publicKey, digest, signature []byte) bool {
	size := (curve.Params().BitSize + 7) / 8
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, publicKey)
	if err != nil || len(signature) != 2*size {
		return false
	}
	r := new(big.Int).SetBytes(signature[:size])
	s := new(big.Int).SetBytes(signature[size:])
	return ecdsa.Verify(pub, digest, r, s)
}

// publicKeyForm is a public key as the server takes it: standard base64 of
// an uncompressed point on the curve.
func publicKeyForm(curve elliptic.Curve, text string) bool {
	b, ok := strictBase64(text)
	if !ok {
		return false
	}
	_, err := ecdsa.ParseUncompressedPublicKey(curve, b)
	return err == nil
}

// The KEM's shared secret, composed from crypto/mlkem and crypto/ecdh
// (draft-irtf-cfrg-hybrid-kems-12's C2PRI combiner).
func combine(ssPQ, ssT, ctT, ekT []byte) []byte {
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssT)
	h.Write(ctT)
	h.Write(ekT)
	h.Write([]byte(label))
	return h.Sum(nil)
}

// Deterministic encapsulation (draft-irtf-cfrg-hybrid-kems-12, Appendix A):
// 32 bytes of randomness for ML-KEM, then 48 for P-384's ephemeral scalar.
func encapsDerand(ek, randomness []byte) (ss, ct []byte) {
	if len(randomness) != 80 || len(ek) != encLen {
		fail("deterministic encapsulation takes 80 bytes and a 1,665-byte key")
	}
	ekPQ := must(mlkem.NewEncapsulationKey1024(ek[:mlkem.EncapsulationKeySize1024]))
	ekT := must(ecdh.P384().NewPublicKey(ek[mlkem.EncapsulationKeySize1024:]))
	ssPQ, ctPQ := must2(mlkemtest.Encapsulate1024(ekPQ, randomness[:32]))
	skE := must(ecdh.P384().NewPrivateKey(randomness[32:]))
	ssT := must(skE.ECDH(ekT))
	ctT := skE.PublicKey().Bytes()
	return combine(ssPQ, ssT, ctT, ekT.Bytes()), append(append([]byte{}, ctPQ...), ctT...)
}

// A reader: its own private key, and its own public key as it makes it from
// the seed (never one it was told).
type reader struct {
	sk        hpke.PrivateKey
	publicKey []byte
}

func readerFromSeed(seed []byte) reader {
	sk := must(kem.NewPrivateKey(seed))
	pub := append([]byte{format, kemID >> 8, kemID & 0xff}, sk.PublicKey().Bytes()...)
	return reader{sk, pub}
}

func info(purpose int) []byte {
	return append([]byte("passbundle wrap v1\x00"), purposes[purpose]...)
}

func aad(header []byte, context []string) []byte {
	out := append(append([]byte{}, header...), 0)
	return append(out, strings.Join(context, "\x00")...)
}

type refused struct{ at string }

func (r refused) Error() string { return "refused at " + r.at }

// open follows DESIGN.md's order, all before decapsulating: `pq1.`,
// standard base64, then with at least 7 bytes the format and the suite,
// then 1,785 bytes, the purpose expected, the SHA-256 of the reader's own
// public key; then HPKE with the same info and aad, and 64 bytes.
func open(text string, me reader, purpose int, context []string) ([]byte, error) {
	if !strings.HasPrefix(text, "pq1.") {
		return nil, refused{"prefix"}
	}
	raw, ok := strictBase64(text[4:])
	if !ok {
		return nil, refused{"base64"}
	}
	if len(raw) < 7 {
		return nil, refused{"length"}
	}
	if raw[0] != format {
		return nil, refused{"format"}
	}
	if binary.BigEndian.Uint16(raw[1:3]) != kemID || binary.BigEndian.Uint16(raw[3:5]) != kdfID || binary.BigEndian.Uint16(raw[5:7]) != aeadID {
		return nil, refused{"suite"}
	}
	if len(raw) != wrapLen {
		return nil, refused{"length"}
	}
	if int(raw[7]) != purpose {
		return nil, refused{"purpose"}
	}
	mine := sha256.Sum256(me.publicKey)
	if !hmac.Equal(raw[8:headerLen], mine[:]) {
		return nil, refused{"recipient"}
	}
	r, err := hpke.NewRecipient(raw[headerLen : headerLen+encLen], me.sk, kdf, aead, info(purpose))
	if err != nil {
		return nil, refused{"open"}
	}
	key, err := r.Open(aad(raw[:headerLen], context), raw[headerLen+encLen:])
	if err != nil || len(key) != 64 {
		return nil, refused{"open"}
	}
	return key, nil
}

// The form the server checks before it stores a wrap: the whole header,
// with the purpose and the recipient's hash it expects there.
func wrapHeaderForm(text string, purpose int, recipientPublicKey []byte) bool {
	if !strings.HasPrefix(text, "pq1.") {
		return false
	}
	raw, ok := strictBase64(text[4:])
	if !ok || len(raw) != wrapLen || raw[0] != format || binary.BigEndian.Uint16(raw[1:3]) != kemID ||
		binary.BigEndian.Uint16(raw[3:5]) != kdfID || binary.BigEndian.Uint16(raw[5:7]) != aeadID || int(raw[7]) != purpose {
		return false
	}
	want := sha256.Sum256(recipientPublicKey)
	return bytes.Equal(raw[8:headerLen], want[:])
}

// Helpers.

type kemPart struct {
	From         string `json:"from"`
	Randomness   string `json:"randomness"`
	Enc          string `json:"enc"`
	SharedSecret string `json:"sharedSecret"`
}

type hpkeKeys struct {
	Key       string `json:"key"`
	BaseNonce string `json:"baseNonce"`
}

type hybridWrap struct {
	Purpose int      `json:"purpose"`
	Context []string `json:"context"`
	Info    string   `json:"info"`
	Aad     string   `json:"aad"`
	Kem     kemPart  `json:"kem"`
	Hpke    hpkeKeys `json:"hpke"`
	Wrap    string   `json:"wrap"`
}

type sealedValue struct {
	Nonce  string `json:"nonce"`
	Aad    string `json:"aad"`
	Sealed string `json:"sealed"`
}

type pin struct {
	Key       string `json:"key"`
	IV        string `json:"iv"`
	Plaintext string `json:"plaintext"`
	Sealed    string `json:"sealed"`
}

type entry struct {
	Name              string      `json:"name"`
	ID                string      `json:"id"`
	Kind              string      `json:"kind"`
	Organization      *string     `json:"organization"`
	PersonID          string      `json:"personId"`
	PersonEmail       string      `json:"personEmail"`
	PersonKeySha256   string      `json:"personKeySha256"`
	UserKey           string      `json:"userKey"`
	Helper            string      `json:"helper"`
	HelperID          string      `json:"helperId"`
	HelperEmail       string      `json:"helperEmail"`
	HelperKey         string      `json:"helperKey"`
	HelperKeySha256   string      `json:"helperKeySha256"`
	HelperHalf        string      `json:"helperHalf"`
	HelperHalfWrap    hybridWrap  `json:"helperHalfWrap"`
	ServerHalf        string      `json:"serverHalf"`
	ServerHalfSealed  sealedValue `json:"serverHalfSealed"`
	ApprovalKey       string      `json:"approvalKey"`
	ApprovalKeySealed sealedValue `json:"approvalKeySealed"`
	RecoveryKey       string      `json:"recoveryKey"`
	KeyWrapIV         string      `json:"keyWrapIv"`
	KeyWrap           string      `json:"keyWrap"`
	HelperPin         pin         `json:"helperPin"`
}

// The inputs of a bound comparison, either kind, as the vectors write them.
type comparison struct {
	Name             string `json:"name"`
	RequestID        string `json:"requestId"`
	RequestKey       string `json:"requestKey"`
	RequestKeySha256 string `json:"requestKeySha256"`
	EntryID          string `json:"entryId"`
	PersonID         string `json:"personId"`
	PersonEmail      string `json:"personEmail"`
	PersonKeySha256  string `json:"personKeySha256"`
	HelperID         string `json:"helperId"`
	HelperEmail      string `json:"helperEmail"`
	HelperKeySha256  string `json:"helperKeySha256"`
	Round            int    `json:"round"`
	AskerNonce       string `json:"askerNonce"`
	HelperNonce      string `json:"helperNonce"`
	PersonNonce      string `json:"personNonce"`
	Commitment       string `json:"commitment"`
	Hash             string `json:"hash"`
	Number           string `json:"number"`
	ApprovalMac      string `json:"approvalMac"`
	OpenMac          string `json:"openMac"`
	DenyMac          string `json:"denyMac"`
	WrongNumberMac   string `json:"wrongNumberMac"`
}

type halfRef struct {
	Entry string `json:"entry"`
	Half  string `json:"half"`
}

type differs struct {
	Name   string `json:"name"`
	Field  string `json:"field"`
	Value  any    `json:"value"`
	Number string `json:"number"`
}

type orderEvent struct {
	Type       string `json:"type"`
	Round      int    `json:"round"`
	Key        string `json:"key"`
	Value      string `json:"value"`
	Commitment string `json:"commitment"`
	Nonce      string `json:"nonce"`
	Match      bool   `json:"match"`
	Expect     string `json:"expect"`
}

type orderCase struct {
	Name     string       `json:"name"`
	Role     string       `json:"role"`
	Protocol string       `json:"protocol"`
	ID       string       `json:"id"`
	Events   []orderEvent `json:"events"`
}

type helpersSuite struct {
	Format    int    `json:"format"`
	Kem       int    `json:"kem"`
	Kdf       int    `json:"kdf"`
	Aead      int    `json:"aead"`
	WrapBytes int    `json:"wrapBytes"`
	Prefix    string `json:"prefix"`
}

type purposeInfo struct {
	Purpose int    `json:"purpose"`
	Name    string `json:"name"`
	Info    string `json:"info"`
}

type helpersDerivation struct {
	HelperSalt     string            `json:"helperSalt"`
	ApprovalSalt   string            `json:"approvalSalt"`
	NumberLabel    string            `json:"numberLabel"`
	ConfirmLabel   string            `json:"confirmLabel"`
	SealLabel      string            `json:"sealLabel"`
	ListLabel      string            `json:"listLabel"`
	HelperPinLabel string            `json:"helperPinLabel"`
	MacLabels      map[string]string `json:"macLabels"`
	AliveLabel     string            `json:"aliveLabel"`
	Digits         int               `json:"digits"`
	Rounds         int               `json:"rounds"`
}

type sealVectors struct {
	Secret string `json:"secret"`
	Key    string `json:"key"`
}

type hybridKey struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	ID               string `json:"id"`
	Seed             string `json:"seed"`
	PublicKey        string `json:"publicKey"`
	Sha256           string `json:"sha256"`
	PrivateFormKey   string `json:"privateFormKey"`
	PrivateFormType2 string `json:"privateFormType2"`
}

type macRefusal struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Mac        string `json:"mac"`
	Entry      string `json:"entry"`
	RequestID  string `json:"requestId"`
	Round      int    `json:"round"`
	Hash       string `json:"hash"`
	Commitment string `json:"commitment"`
}

type handOffVectors struct {
	Name      string   `json:"name"`
	Entry     string   `json:"entry"`
	Purpose   int      `json:"purpose"`
	Recipient string   `json:"recipient"`
	Context   []string `json:"context"`
	Key       string   `json:"key"`
	Info      string   `json:"info"`
	Aad       string   `json:"aad"`
	Kem       kemPart  `json:"kem"`
	Hpke      hpkeKeys `json:"hpke"`
	Wrap      string   `json:"wrap"`
}

type recoveryVectors struct {
	RequestID            string `json:"requestId"`
	HandOff              string `json:"handOff"`
	ServerHalf           string `json:"serverHalf"`
	KeyWrap              string `json:"keyWrap"`
	EntryID              string `json:"entryId"`
	PersonID             string `json:"personId"`
	RecoveryKey          string `json:"recoveryKey"`
	UserKey              string `json:"userKey"`
	AccountPrivateForm   string `json:"accountPrivateForm"`
	BoundPersonKeySha256 string `json:"boundPersonKeySha256"`
}

type fakeRecovery struct {
	UserKey              string `json:"userKey"`
	AccountPrivateForm   string `json:"accountPrivateForm"`
	BoundPersonKeySha256 string `json:"boundPersonKeySha256"`
	RefusedAt            string `json:"refusedAt"`
}

type halvesRefusal struct {
	Name      string  `json:"name"`
	First     halfRef `json:"first"`
	Second    halfRef `json:"second"`
	EntryID   string  `json:"entryId"`
	PersonID  string  `json:"personId"`
	KeyWrap   string  `json:"keyWrap"`
	RefusedAt string  `json:"refusedAt"`
}

type sealRefusal struct {
	Name    string `json:"name"`
	Sealed  string `json:"sealed"`
	Kind    string `json:"kind"`
	EntryID string `json:"entryId"`
	UserID  string `json:"userId"`
	Secret  string `json:"secret"`
}

type pinRefusal struct {
	Name      string `json:"name"`
	Entry     string `json:"entry"`
	EntryID   string `json:"entryId"`
	PersonID  string `json:"personId"`
	Email     string `json:"email"`
	KeySha256 string `json:"keySha256"`
}

type helperKeyChange struct {
	Name       string `json:"name"`
	Entry      string `json:"entry"`
	OldUserKey string `json:"oldUserKey"`
	NewUserKey string `json:"newUserKey"`
}

type helperList struct {
	Name      string   `json:"name"`
	PersonID  string   `json:"personId"`
	Counter   uint64   `json:"counter"`
	UserKey   string   `json:"userKey"`
	Entries   []string `json:"entries"`
	Plaintext string   `json:"plaintext"`
	IV        string   `json:"iv"`
	Sealed    string   `json:"sealed"`
}

type listRefusal struct {
	Name           string  `json:"name"`
	List           string  `json:"list"`
	Remembered     uint64  `json:"remembered"`
	RememberedList string  `json:"rememberedList"`
	RefusedAt      *string `json:"refusedAt"`
}

type listEntryRefusal struct {
	Name        string `json:"name"`
	List        string `json:"list"`
	EntryID     string `json:"entryId"`
	HelperID    string `json:"helperId"`
	HelperEmail string `json:"helperEmail"`
	Kind        string `json:"kind"`
	KeySha256   string `json:"keySha256"`
}

type sealTarget struct {
	Name         string   `json:"name"`
	StoredSha256 string   `json:"storedSha256"`
	Key          string   `json:"key"`
	Purpose      int      `json:"purpose"`
	Context      []string `json:"context"`
	Wrap         string   `json:"wrap"`
	Sealed       bool     `json:"sealed"`
	RefusedAt    *string  `json:"refusedAt"`
}

type aliveRefusal struct {
	Name      string `json:"name"`
	Entry     string `json:"entry"`
	Challenge string `json:"challenge"`
}

type aliveVectors struct {
	Entry     string         `json:"entry"`
	Challenge string         `json:"challenge"`
	Mac       string         `json:"mac"`
	Refusals  []aliveRefusal `json:"refusals"`
}

type keyChangeRefusal struct {
	Name       string `json:"name"`
	HelperHalf string `json:"helperHalf"`
	ServerHalf string `json:"serverHalf"`
	KeyWrap    string `json:"keyWrap"`
	EntryID    string `json:"entryId"`
	PersonID   string `json:"personId"`
	RefusedAt  string `json:"refusedAt"`
}

type keyChangeVectors struct {
	NewUserKey         string             `json:"newUserKey"`
	AccountPrivateForm string             `json:"accountPrivateForm"`
	Entry              entry              `json:"entry"`
	Refusals           []keyChangeRefusal `json:"refusals"`
}

type wrapRefusal struct {
	Name      string   `json:"name"`
	Wrap      string   `json:"wrap"`
	Reader    string   `json:"reader"`
	Purpose   int      `json:"purpose"`
	Context   []string `json:"context"`
	RefusedAt string   `json:"refusedAt"`
	Outcome   string   `json:"outcome"`
}

type helperHalfForm struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	HelperKey string `json:"helperKey"`
	Valid     bool   `json:"valid"`
}

type handOffForm struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Request string `json:"request"`
	Valid   bool   `json:"valid"`
}

type helpersForms struct {
	HelperHalves   []helperHalfForm `json:"helperHalves"`
	HandOffs       []handOffForm    `json:"handOffs"`
	ThirtyTwoBytes []form           `json:"thirtyTwoBytes"`
}

type helpersFile struct {
	Suite              helpersSuite       `json:"suite"`
	Purposes           []purposeInfo      `json:"purposes"`
	Derivation         helpersDerivation  `json:"derivation"`
	Seal               sealVectors        `json:"seal"`
	Keys               []hybridKey        `json:"keys"`
	Entries            []entry            `json:"entries"`
	Confirms           []comparison       `json:"confirms"`
	ConfirmDiffers     []differs          `json:"confirmDiffers"`
	Approvals          []comparison       `json:"approvals"`
	ApprovalDiffers    []differs          `json:"approvalDiffers"`
	CommitmentRefusals []comparison       `json:"commitmentRefusals"`
	MacRefusals        []macRefusal       `json:"macRefusals"`
	HandOff            handOffVectors     `json:"handOff"`
	Recovery           recoveryVectors    `json:"recovery"`
	FakeRecovery       fakeRecovery       `json:"fakeRecovery"`
	HalvesRefused      []halvesRefusal    `json:"halvesRefused"`
	SealRefusals       []sealRefusal      `json:"sealRefusals"`
	PinRefusals        []pinRefusal       `json:"pinRefusals"`
	HelperKeyChange    helperKeyChange    `json:"helperKeyChange"`
	Lists              []helperList       `json:"lists"`
	ListRefusals       []listRefusal      `json:"listRefusals"`
	ListEntryRefusals  []listEntryRefusal `json:"listEntryRefusals"`
	SealTargets        []sealTarget       `json:"sealTargets"`
	Alive              aliveVectors       `json:"alive"`
	KeyChange          keyChangeVectors   `json:"keyChange"`
	ReplacedHelperKey  entry              `json:"replacedHelperKey"`
	Order              []orderCase        `json:"order"`
	Refusals           []wrapRefusal      `json:"refusals"`
	Forms              helpersForms       `json:"forms"`
}

func checkWrap(what string, w hybridWrap, me reader, key []byte) {
	raw, ok := strictBase64(strings.TrimPrefix(w.Wrap, "pq1."))
	if !ok || len(raw) != wrapLen || len(w.Wrap) != 2384 {
		fail("%s: a wrap is 1,785 bytes, 2,384 characters", what)
	}
	same(what+": info", info(w.Purpose), unhex(w.Info))
	same(what+": aad", aad(raw[:headerLen], w.Context), unhex(w.Aad))
	same(what+": enc", raw[headerLen : headerLen+encLen], unhex(w.Kem.Enc))
	ss, enc := encapsDerand(me.publicKey[3:], unhex(w.Kem.Randomness))
	same(what+": enc from its randomness", enc, unhex(w.Kem.Enc))
	same(what+": shared secret from its randomness", ss, unhex(w.Kem.SharedSecret))
	got, err := open(w.Wrap, me, w.Purpose, w.Context)
	if err != nil {
		fail("%s: %v", what, err)
	}
	same(what, got, key)
}

func sixDigits(hash []byte) string {
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(hash[:8])%1000000)
}

// Approving a request: the commitment covers the request, the round, the
// request key's hash, and the asking device's nonce; the number, everything
// the helper's device holds too.
func approvalCommitment(numberLabel string, c comparison) []byte {
	return sum([]byte(numberLabel+"\x00commit\x00"+c.RequestID+"\x00"), []byte{byte(c.Round)},
		unhex(c.RequestKeySha256), mustB64("asker's nonce", c.AskerNonce))
}

func approvalHash(numberLabel string, c comparison) []byte {
	return sum([]byte(numberLabel+"\x00number\x00"+c.RequestID+"\x00"+c.EntryID+"\x00"+c.PersonID+"\x00"+c.HelperID+"\x00"),
		[]byte{byte(c.Round)}, unhex(c.RequestKeySha256), unhex(c.PersonKeySha256),
		mustB64("asker's nonce", c.AskerNonce), mustB64("helper's nonce", c.HelperNonce))
}

// Confirming a helper: the helper's device commits to its key; the number
// binds both people's ids, emails, and keys.
func confirmCommitment(confirmLabel string, c comparison) []byte {
	return sum([]byte(confirmLabel+"\x00commit\x00"+c.EntryID+"\x00"), []byte{byte(c.Round)},
		unhex(c.HelperKeySha256), mustB64("helper's nonce", c.HelperNonce))
}

func confirmHash(confirmLabel string, c comparison) []byte {
	return sum([]byte(confirmLabel+"\x00number\x00"+c.EntryID+"\x00"+c.PersonID+"\x00"+c.PersonEmail+"\x00"+c.HelperID+"\x00"+c.HelperEmail+"\x00"),
		[]byte{byte(c.Round)}, unhex(c.HelperKeySha256), unhex(c.PersonKeySha256),
		mustB64("helper's nonce", c.HelperNonce), mustB64("person's nonce", c.PersonNonce))
}

// The MACs a helper's device sends, each kind under its own label: approve
// and a wrong number over the number's hash, open over the commitment it
// stored, deny over nothing more.
var macLabels = map[string]string{
	"approve":      "passbundle helper approval v1",
	"open":         "passbundle helper open v1",
	"deny":         "passbundle helper deny v1",
	"wrong number": "passbundle helper wrong number v1",
}

func helperMac(kind string, approvalKey []byte, requestID, entryID string, round int, tail []byte) []byte {
	label, ok := macLabels[kind]
	if !ok {
		fail("no MAC kind %q", kind)
	}
	m := hmac.New(sha256.New, approvalKey)
	m.Write([]byte(label + "\x00" + requestID + "\x00" + entryID + "\x00"))
	m.Write([]byte{byte(round)})
	m.Write(tail)
	return m.Sum(nil)
}

// with returns c with one field changed, refusing a field it doesn't know or
// a value that's the same as before, so a case changes exactly one input.
func with(c comparison, field string, value any) comparison {
	if field == "round" {
		f, ok := value.(float64)
		if !ok || int(f) == c.Round {
			fail("field round: %v", value)
		}
		c.Round = int(f)
		return c
	}
	text, ok := value.(string)
	if !ok {
		fail("field %s: %v", field, value)
	}
	var target *string
	switch field {
	case "requestId":
		target = &c.RequestID
	case "requestKeySha256":
		target = &c.RequestKeySha256
	case "entryId":
		target = &c.EntryID
	case "personId":
		target = &c.PersonID
	case "personEmail":
		target = &c.PersonEmail
	case "personKeySha256":
		target = &c.PersonKeySha256
	case "helperId":
		target = &c.HelperID
	case "helperEmail":
		target = &c.HelperEmail
	case "helperKeySha256":
		target = &c.HelperKeySha256
	case "askerNonce":
		target = &c.AskerNonce
	case "helperNonce":
		target = &c.HelperNonce
	case "personNonce":
		target = &c.PersonNonce
	default:
		fail("no field %q", field)
	}
	if *target == text {
		fail("field %s: the same value", field)
	}
	*target = text
	return c
}

// The typer's and the shower's order rules, written here from DESIGN.md.
// The typer takes the full key with each commitment and hashes it itself; a
// device that took no earlier round of a request takes any round from 1 to 3
// as its first, then only the next; it freezes the inputs it doesn't make
// before its nonce; a reveal that doesn't match, a changed input, or a wrong
// number ends everything.
func runTyper(name, protocol, id string, events []orderEvent, numberLabel, confirmLabel string, publicKeys map[string][]byte) {
	type kept struct{ keySha256, commitment string }
	last, ended := 0, false
	stored := map[int]kept{}
	inputs := map[int]string{}
	made := map[int]bool{}
	revealed := map[int]bool{}
	typed := map[int]bool{}
	for i, ev := range events {
		var result string
		switch {
		case ended:
			result = "ended"
		case ev.Type == "commit":
			_, seen := stored[ev.Round]
			switch {
			case seen:
				result = "second commitment"
			case ev.Round < 1 || ev.Round > 3:
				result = "above 3"
			case last != 0 && ev.Round != last+1:
				result = "not next"
			default:
				key, ok := publicKeys[ev.Key]
				if !ok {
					fail("%s: no key %q", name, ev.Key)
				}
				stored[ev.Round] = kept{hex.EncodeToString(sum(key)), ev.Commitment}
				last = ev.Round
				result = "ok"
			}
		case ev.Type == "inputs":
			held, has := inputs[ev.Round]
			switch {
			case ev.Round != last:
				result = "not current"
			case has && held != ev.Value:
				ended = true
				result = "inputs changed"
			default:
				inputs[ev.Round] = ev.Value
				result = "ok"
			}
		case ev.Type == "nonce":
			_, has := inputs[ev.Round]
			switch {
			case ev.Round != last:
				result = "not current"
			case !has:
				result = "no inputs"
			case made[ev.Round]:
				result = "already made"
			default:
				made[ev.Round] = true
				result = "ok"
			}
		case ev.Type == "reveal":
			s, seen := stored[ev.Round]
			switch {
			case ev.Round != last || !seen:
				result = "not current"
			case !made[ev.Round]:
				result = "no nonce"
			case revealed[ev.Round]:
				result = "already revealed"
			default:
				var want []byte
				if protocol == "approval" {
					want = approvalCommitment(numberLabel, comparison{RequestID: id, Round: ev.Round, RequestKeySha256: s.keySha256, AskerNonce: ev.Nonce})
				} else {
					want = confirmCommitment(confirmLabel, comparison{EntryID: id, Round: ev.Round, HelperKeySha256: s.keySha256, HelperNonce: ev.Nonce})
				}
				if b64(want) != s.commitment {
					ended = true
					result = "commitment"
				} else {
					revealed[ev.Round] = true
					result = "ok"
				}
			}
		case ev.Type == "typed":
			switch {
			case ev.Round != last || !revealed[ev.Round]:
				result = "not current"
			case typed[ev.Round]:
				result = "already typed"
			default:
				typed[ev.Round] = true
				if ev.Match {
					result = "ok"
				} else {
					ended = true
					result = "mismatch"
				}
			}
		default:
			fail("%s: no event %q", name, ev.Type)
		}
		sameText(fmt.Sprintf("%s: event %d", name, i+1), result, ev.Expect)
	}
}

// The shower goes up one round at a time to 3, freezes the typer's nonce and
// every input it doesn't make before it reveals, reveals once a round, and a
// second, different nonce or a changed input ends everything.
func runShower(name string, events []orderEvent) {
	last, ended := 0, false
	nonces := map[int]string{}
	inputs := map[int]string{}
	revealed := map[int]bool{}
	for i, ev := range events {
		var result string
		switch {
		case ended:
			result = "ended"
		case ev.Type == "commit":
			switch {
			case ev.Round > 3:
				result = "above 3"
			case ev.Round != last+1:
				result = "not next"
			default:
				last = ev.Round
				result = "ok"
			}
		case ev.Type == "typerNonce":
			held, has := nonces[ev.Round]
			switch {
			case ev.Round != last:
				result = "not current"
			case has && held != ev.Nonce:
				ended = true
				result = "second nonce"
			default:
				nonces[ev.Round] = ev.Nonce
				result = "ok"
			}
		case ev.Type == "inputs":
			held, has := inputs[ev.Round]
			switch {
			case ev.Round != last:
				result = "not current"
			case has && held != ev.Value:
				ended = true
				result = "inputs changed"
			default:
				inputs[ev.Round] = ev.Value
				result = "ok"
			}
		case ev.Type == "reveal":
			_, hasNonce := nonces[ev.Round]
			_, hasInputs := inputs[ev.Round]
			switch {
			case ev.Round != last:
				result = "not current"
			case !hasNonce:
				result = "no nonce"
			case !hasInputs:
				result = "no inputs"
			case revealed[ev.Round]:
				result = "already revealed"
			default:
				revealed[ev.Round] = true
				result = "ok"
			}
		default:
			fail("%s: no event %q", name, ev.Type)
		}
		sameText(fmt.Sprintf("%s: event %d", name, i+1), result, ev.Expect)
	}
}

func checkHelpers(dir string) {
	var v helpersFile
	readJSON(filepath.Join(dir, "recovery-helpers-v1.json"), &v)
	if v.Suite.Format != format || v.Suite.Kem != kemID || v.Suite.Kdf != kdfID || v.Suite.Aead != aeadID ||
		v.Suite.WrapBytes != wrapLen || v.Suite.Prefix != "pq1." {
		fail("helpers: the suite isn't this one")
	}
	if len(v.Purposes) != 2 {
		fail("helpers: purposes 7 and 8")
	}
	for _, p := range v.Purposes {
		if (p.Purpose != 7 && p.Purpose != 8) || purposes[p.Purpose] != p.Name {
			fail("helpers: purpose %d is %q", p.Purpose, purposes[p.Purpose])
		}
		same(fmt.Sprintf("purpose %d's info", p.Purpose), info(p.Purpose), unhex(p.Info))
	}
	d := v.Derivation
	if d.HelperSalt != "passbundle recovery helper v1" || d.ApprovalSalt != "passbundle helper approval key v1" ||
		d.NumberLabel != "passbundle helper number v1" || d.ConfirmLabel != "passbundle helper confirm v1" ||
		d.SealLabel != "passbundle recovery helper halves v1" || d.ListLabel != "passbundle helper list v1" ||
		d.HelperPinLabel != "passbundle helped pin v1" || d.Digits != 6 || d.Rounds != 3 {
		fail("helpers: the derivation's labels, digits, and rounds")
	}
	sameText("the alive label", d.AliveLabel, "passbundle helper alive v1")
	if len(d.MacLabels) != len(macLabels) {
		fail("helpers: four MAC labels")
	}
	for kind, label := range macLabels {
		sameText("the MAC label for "+kind, d.MacLabels[kind], label)
	}

	readers := map[string]reader{}
	publicKeys := map[string][]byte{}
	accountKeyHash := map[string]string{}
	seeds := map[string][]byte{}
	for _, k := range v.Keys {
		seed := unhex(k.Seed)
		me := readerFromSeed(seed)
		readers[k.Name] = me
		seeds[k.Name] = seed
		if k.Kind == "helper key" && k.PrivateFormType2 != "" {
			fail("%s: a helper key's seed is never kept under a user key", k.Name)
		}
		pub := mustB64(k.Name+"'s public key", k.PublicKey)
		same(k.Name+"'s public key from its seed", pub, me.publicKey)
		same(k.Name+"'s SHA-256", sum(pub), unhex(k.Sha256))
		publicKeys[k.Name] = pub
		if k.Kind == "account" {
			accountKeyHash[k.ID] = k.Sha256
		}
		if k.PrivateFormType2 != "" {
			same(k.Name+"'s private form", must(openType2(k.PrivateFormType2, unhex(k.PrivateFormKey))),
				append([]byte{format, kemID >> 8, kemID & 0xff}, seed...))
		}
	}

	sealSecret := mustB64("the seal secret", v.Seal.Secret)
	sealKey := must(hkdf.Key(sha256.New, sealSecret, nil, d.SealLabel, 32))
	same("the helpers' seal key", sealKey, unhex(v.Seal.Key))
	halfAad := func(entryID, userID string) []byte {
		return []byte("recovery helper half\x00entry " + entryID + "\x00user " + userID)
	}
	approvalKeyAad := func(entryID, userID string) []byte {
		return []byte("recovery helper approval key\x00entry " + entryID + "\x00user " + userID)
	}
	recoveryKey := func(helperHalf, serverHalf []byte, entryID, userID string) []byte {
		return must(hkdf.Key(sha256.New, append(append([]byte{}, helperHalf...), serverHalf...), []byte(d.HelperSalt), entryID+"\x00"+userID, 64))
	}
	approvalKeyOf := func(helperHalf []byte, entryID, userID string) []byte {
		return must(hkdf.Key(sha256.New, helperHalf, []byte(d.ApprovalSalt), entryID+"\x00"+userID, 32))
	}
	pinKey := func(helperKey, helperID string) []byte {
		return must(hkdf.Key(sha256.New, seeds[helperKey], []byte(d.HelperPinLabel), helperID, 64))
	}
	listItem := func(entryID, helperID, helperEmail, kind string, helperKeyHash []byte) []byte {
		return append([]byte(entryID+"\x00"+helperID+"\x00"+helperEmail+"\x00"+kind+"\x00"), helperKeyHash...)
	}
	helperPin := func(entryID, personID, personEmail string, personKeyHash []byte) []byte {
		return append([]byte(d.HelperPinLabel+"\x00"+entryID+"\x00"+personID+"\x00"+personEmail+"\x00"), personKeyHash...)
	}

	checkEntry := func(e entry) {
		me, ok := readers[e.HelperKey]
		if !ok {
			fail("%s: no helper key %q", e.Name, e.HelperKey)
		}
		same(e.Name+": the helper key's hash", sum(publicKeys[e.HelperKey]), unhex(e.HelperKeySha256))
		sameText(e.Name+": the person's key hash", e.PersonKeySha256, accountKeyHash[e.PersonID])
		if e.HelperHalfWrap.Purpose != 7 {
			fail("%s: a helper's half is purpose 7", e.Name)
		}
		want := []string{e.ID, e.PersonID, e.HelperID, e.PersonKeySha256}
		if strings.Join(e.HelperHalfWrap.Context, "|") != strings.Join(want, "|") {
			fail("%s: the context is the entry, the person, the helper, and the person's key hash", e.Name)
		}
		helperHalf := unhex(e.HelperHalf)
		serverHalf := unhex(e.ServerHalf)
		if len(helperHalf) != 64 || len(serverHalf) != 64 {
			fail("%s: each half is 64 bytes", e.Name)
		}
		checkWrap(e.Name+": the helper's half", e.HelperHalfWrap, me, helperHalf)
		if !wrapHeaderForm(e.HelperHalfWrap.Wrap, 7, publicKeys[e.HelperKey]) {
			fail("%s: not in the form the server takes", e.Name)
		}

		ad := halfAad(e.ID, e.PersonID)
		same(e.Name+": the half's associated data", ad, unhex(e.ServerHalfSealed.Aad))
		sameText(e.Name+": the server's half sealed", sealGCM(sealKey, unhex(e.ServerHalfSealed.Nonce), ad, serverHalf), e.ServerHalfSealed.Sealed)
		opened, ok := openGCM(sealKey, ad, e.ServerHalfSealed.Sealed)
		if !ok {
			fail("%s: the server's half doesn't open", e.Name)
		}
		same(e.Name+": the server's half", opened, serverHalf)

		ak := approvalKeyOf(helperHalf, e.ID, e.PersonID)
		same(e.Name+": the approval key", ak, unhex(e.ApprovalKey))
		akAad := approvalKeyAad(e.ID, e.PersonID)
		same(e.Name+": the approval key's associated data", akAad, unhex(e.ApprovalKeySealed.Aad))
		sameText(e.Name+": the approval key sealed", sealGCM(sealKey, unhex(e.ApprovalKeySealed.Nonce), akAad, ak), e.ApprovalKeySealed.Sealed)

		k := recoveryKey(helperHalf, serverHalf, e.ID, e.PersonID)
		same(e.Name+": the recovery key", k, unhex(e.RecoveryKey))
		userKey := unhex(e.UserKey)
		same(e.Name+": the key wrap opens to the user key", must(openType2(e.KeyWrap, k)), userKey)
		sameText(e.Name+": the key wrap made again", makeType2(k, unhex(e.KeyWrapIV), userKey), e.KeyWrap)

		hp := helperPin(e.ID, e.PersonID, e.PersonEmail, unhex(e.PersonKeySha256))
		same(e.Name+": the helper's pin", hp, unhex(e.HelperPin.Plaintext))
		pk := pinKey(e.HelperKey, e.HelperID)
		same(e.Name+": the helper's pin key, from the helper key's seed", pk, unhex(e.HelperPin.Key))
		same(e.Name+": the helper's pin opens", must(openType2(e.HelperPin.Sealed, pk)), hp)
		sameText(e.Name+": the helper's pin made again", makeType2(pk, unhex(e.HelperPin.IV), hp), e.HelperPin.Sealed)
		if (e.Kind == "family") != (e.Organization != nil) || (e.Kind != "family" && e.Kind != "named") {
			fail("%s: a family entry names its family, and only it", e.Name)
		}
	}
	entries := map[string]entry{}
	byID := map[string]entry{}
	for _, e := range v.Entries {
		checkEntry(e)
		entries[e.Name] = e
		byID[e.ID] = e
	}

	// Confirming a helper.
	for _, c := range v.Confirms {
		if c.Round < 1 || c.Round > 3 {
			fail("%s: rounds are 1 to 3", c.Name)
		}
		e, ok := byID[c.EntryID]
		if !ok {
			fail("%s: no entry", c.Name)
		}
		sameText(c.Name+": the person", c.PersonID, e.PersonID)
		sameText(c.Name+": the person's email", c.PersonEmail, e.PersonEmail)
		sameText(c.Name+": the person's key", c.PersonKeySha256, e.PersonKeySha256)
		sameText(c.Name+": the helper", c.HelperID, e.HelperID)
		sameText(c.Name+": the helper's email", c.HelperEmail, e.HelperEmail)
		same(c.Name+": the commitment", confirmCommitment(d.ConfirmLabel, c), mustB64("commitment", c.Commitment))
		h := confirmHash(d.ConfirmLabel, c)
		same(c.Name+": the number's hash", h, unhex(c.Hash))
		sameText(c.Name+": the number", sixDigits(h), c.Number)
	}
	sameText("the first confirmation is for the entry's own helper key", v.Confirms[0].HelperKeySha256, byID[v.Confirms[0].EntryID].HelperKeySha256)
	for _, x := range v.ConfirmDiffers {
		got := sixDigits(confirmHash(d.ConfirmLabel, with(v.Confirms[0], x.Field, x.Value)))
		sameText(x.Name, got, x.Number)
		if got == v.Confirms[0].Number {
			fail("%s: the same number", x.Name)
		}
	}

	// Approving a request.
	for _, a := range v.Approvals {
		if a.Round < 1 || a.Round > 3 {
			fail("%s: rounds are 1 to 3", a.Name)
		}
		e, ok := byID[a.EntryID]
		if !ok {
			fail("%s: no entry", a.Name)
		}
		sameText(a.Name+": the helper", a.HelperID, e.HelperID)
		sameText(a.Name+": the person's key", a.PersonKeySha256, e.PersonKeySha256)
		same(a.Name+": the request key's hash", sum(publicKeys[a.RequestKey]), unhex(a.RequestKeySha256))
		same(a.Name+": the commitment", approvalCommitment(d.NumberLabel, a), mustB64("commitment", a.Commitment))
		h := approvalHash(d.NumberLabel, a)
		same(a.Name+": the number's hash", h, unhex(a.Hash))
		sameText(a.Name+": the number", sixDigits(h), a.Number)
		ak := unhex(e.ApprovalKey)
		same(a.Name+": the approval's MAC", helperMac("approve", ak, a.RequestID, a.EntryID, a.Round, h), mustB64("MAC", a.ApprovalMac))
		same(a.Name+": the opening's MAC", helperMac("open", ak, a.RequestID, a.EntryID, a.Round, mustB64("commitment", a.Commitment)), mustB64("MAC", a.OpenMac))
		same(a.Name+": the denial's MAC", helperMac("deny", ak, a.RequestID, a.EntryID, a.Round, nil), mustB64("MAC", a.DenyMac))
		same(a.Name+": the wrong number's MAC", helperMac("wrong number", ak, a.RequestID, a.EntryID, a.Round, h), mustB64("MAC", a.WrongNumberMac))
	}
	first := v.Approvals[0]
	for _, x := range v.ApprovalDiffers {
		got := sixDigits(approvalHash(d.NumberLabel, with(first, x.Field, x.Value)))
		sameText(x.Name, got, x.Number)
		if got == first.Number {
			fail("%s: the same number", x.Name)
		}
	}
	for _, r := range v.CommitmentRefusals {
		sameText(r.Name+": the honest commitment", r.Commitment, first.Commitment)
		if bytes.Equal(approvalCommitment(d.NumberLabel, r), mustB64("commitment", r.Commitment)) {
			fail("%s: the commitment matches", r.Name)
		}
	}
	for _, r := range v.MacRefusals {
		e, ok := entries[r.Entry]
		if !ok {
			fail("%s: no entry", r.Name)
		}
		var tail []byte
		switch r.Kind {
		case "open":
			tail = mustB64("commitment", first.Commitment)
			if r.Commitment != "" {
				tail = mustB64("commitment", r.Commitment)
			}
		case "deny":
		default:
			tail = unhex(r.Hash)
		}
		if hmac.Equal(helperMac(r.Kind, unhex(e.ApprovalKey), r.RequestID, e.ID, r.Round, tail), mustB64("MAC", r.Mac)) {
			fail("%s: matches", r.Name)
		}
		checks++
	}

	// The hand-off, and the user key recovered from it.
	h := v.HandOff
	if h.Purpose != 8 {
		fail("the hand-off is purpose 8")
	}
	cleo := entries[h.Entry]
	r := v.Recovery
	wantContext := []string{r.RequestID, cleo.ID, cleo.PersonID, cleo.HelperID, cleo.PersonKeySha256}
	if strings.Join(h.Context, "|") != strings.Join(wantContext, "|") {
		fail("the hand-off's context is the request, the entry, the person, the helper, and the person's key hash")
	}
	sameText("the request approved", first.RequestID, r.RequestID)
	sameText("the entry approved", first.EntryID, cleo.ID)
	handOffWrap := hybridWrap{Purpose: h.Purpose, Context: h.Context, Info: h.Info, Aad: h.Aad, Kem: h.Kem, Hpke: h.Hpke, Wrap: h.Wrap}
	checkWrap(h.Name, handOffWrap, readers[h.Recipient], unhex(h.Key))
	same("the hand-off carries the helper's half", unhex(h.Key), unhex(cleo.HelperHalf))
	if !wrapHeaderForm(h.Wrap, 8, publicKeys[h.Recipient]) {
		fail("the hand-off isn't in the form the server takes")
	}
	helperHalf, err := open(r.HandOff, readers[h.Recipient], 8, h.Context)
	if err != nil {
		fail("recovery: the hand-off: %v", err)
	}
	k := recoveryKey(helperHalf, unhex(r.ServerHalf), r.EntryID, r.PersonID)
	same("recovery: the recovery key", k, unhex(r.RecoveryKey))
	userKey := must(openType2(r.KeyWrap, k))
	same("recovery: the user key", userKey, unhex(r.UserKey))
	// The recovered user key must open an account private form whose public
	// key has the hash the number bound (the one the helper's pin holds).
	keyHashFrom := func(userKey []byte, privateForm string) string {
		pf, err := openType2(privateForm, userKey)
		if err != nil || len(pf) != 35 || pf[0] != format || binary.BigEndian.Uint16(pf[1:3]) != kemID {
			return "no private form"
		}
		return hex.EncodeToString(sum(readerFromSeed(pf[3:]).publicKey))
	}
	sameText("recovery: the bound key hash", r.BoundPersonKeySha256, first.PersonKeySha256)
	sameText("recovery: the recovered key's hash", keyHashFrom(userKey, r.AccountPrivateForm), r.BoundPersonKeySha256)
	f := v.FakeRecovery
	if f.RefusedAt != "key hash" || keyHashFrom(unhex(f.UserKey), f.AccountPrivateForm) == f.BoundPersonKeySha256 {
		fail("made-up keys: not refused at the key hash")
	}
	checks++

	halfBytes := func(h halfRef) []byte {
		e, ok := entries[h.Entry]
		if !ok {
			fail("no entry %q", h.Entry)
		}
		switch h.Half {
		case "helper":
			return unhex(e.HelperHalf)
		case "server":
			return unhex(e.ServerHalf)
		}
		fail("no half %q", h.Half)
		return nil
	}
	for _, x := range v.HalvesRefused {
		_, err := openType2(entries[x.KeyWrap].KeyWrap, recoveryKey(halfBytes(x.First), halfBytes(x.Second), x.EntryID, x.PersonID))
		if x.RefusedAt != "mac" || !errors.Is(err, errMAC) {
			fail("%s: not refused at its MAC", x.Name)
		}
		checks++
	}
	otherSealKey := must(hkdf.Key(sha256.New, bytes.Repeat([]byte{0x11}, 32), nil, d.SealLabel, 32))
	for _, x := range v.SealRefusals {
		key := sealKey
		if x.Secret == "another" {
			key = otherSealKey
		}
		ad := halfAad(x.EntryID, x.UserID)
		if x.Kind == "approval key" {
			ad = approvalKeyAad(x.EntryID, x.UserID)
		}
		if _, ok := openGCM(key, ad, x.Sealed); ok {
			fail("%s: opened", x.Name)
		}
		checks++
	}
	for _, x := range v.PinRefusals {
		e, ok := entries[x.Entry]
		if !ok {
			fail("%s: no entry", x.Name)
		}
		got := must(openType2(e.HelperPin.Sealed, pinKey(e.HelperKey, e.HelperID)))
		if bytes.Equal(helperPin(x.EntryID, x.PersonID, x.Email, unhex(x.KeySha256)), got) {
			fail("%s: matches", x.Name)
		}
		checks++
	}
	// A helper's own key change leaves the pin alone: no user key opens it.
	hk := v.HelperKeyChange
	hkEntry := entries[hk.Entry]
	for _, uk := range []string{hk.OldUserKey, hk.NewUserKey} {
		if _, err := openType2(hkEntry.HelperPin.Sealed, unhex(uk)); !errors.Is(err, errMAC) {
			fail("%s: a user key opens the pin", hk.Name)
		}
		checks++
	}

	// The person's helper lists, and what their devices refuse.
	lists := map[string][]byte{}
	for _, l := range v.Lists {
		type item struct {
			id   string
			body []byte
		}
		items := []item{}
		for _, name := range l.Entries {
			e, ok := entries[name]
			if !ok {
				e, ok = map[string]entry{v.KeyChange.Entry.Name: v.KeyChange.Entry}[name]
			}
			if !ok {
				fail("%s: no entry %q", l.Name, name)
			}
			items = append(items, item{e.ID, listItem(e.ID, e.HelperID, e.HelperEmail, e.Kind, unhex(e.HelperKeySha256))})
		}
		for i := 1; i < len(items); i++ {
			for j := i; j > 0 && items[j].id < items[j-1].id; j-- {
				items[j], items[j-1] = items[j-1], items[j]
			}
		}
		counter := make([]byte, 8)
		binary.BigEndian.PutUint64(counter, l.Counter)
		text := append([]byte(d.ListLabel+"\x00"+l.PersonID+"\x00"), counter...)
		for _, it := range items {
			text = append(text, it.body...)
		}
		same(l.Name, text, unhex(l.Plaintext))
		userKey := unhex(l.UserKey)
		same(l.Name+" opens", must(openType2(l.Sealed, userKey)), text)
		sameText(l.Name+" made again", makeType2(userKey, unhex(l.IV), text), l.Sealed)
		lists[l.Name] = text
	}
	// Each refusal reads the counter from the sealed list itself.
	counterOf := map[string]uint64{}
	for _, l := range v.Lists {
		text := must(openType2(l.Sealed, unhex(l.UserKey)))
		at := len(d.ListLabel) + 1 + len(l.PersonID) + 1
		if len(text) < at+8 {
			fail("%s: too short for its counter", l.Name)
		}
		counterOf[l.Name] = binary.BigEndian.Uint64(text[at : at+8])
		if counterOf[l.Name] != l.Counter {
			fail("%s: its counter", l.Name)
		}
	}
	// A device that has seen a list refuses an older one, none at all, and
	// one at the counter it remembers whose content isn't what it saw there.
	for _, x := range v.ListRefusals {
		seen, ok := lists[x.RememberedList]
		if !ok || counterOf[x.RememberedList] != x.Remembered {
			fail("%s: the list it remembers", x.Name)
		}
		want := ""
		if x.List == "" {
			if x.Remembered > 0 {
				want = "no list"
			}
		} else {
			counter, ok := counterOf[x.List]
			if !ok {
				fail("%s: no list %q", x.Name, x.List)
			}
			if counter < x.Remembered {
				want = "older"
			} else if counter == x.Remembered && !bytes.Equal(lists[x.List], seen) {
				want = "other content"
			}
		}
		got := ""
		if x.RefusedAt != nil {
			got = *x.RefusedAt
		}
		sameText(x.Name, got, want)
		checks++
	}
	for _, x := range v.ListEntryRefusals {
		if bytes.Contains(lists[x.List], listItem(x.EntryID, x.HelperID, x.HelperEmail, x.Kind, unhex(x.KeySha256))) {
			fail("%s: the list holds it", x.Name)
		}
		checks++
	}
	// Each seal target is a real wrap: the key its header names must be the
	// key it was sealed to, which opens it, and the device seals only when
	// that's the key it kept.
	for _, t := range v.SealTargets {
		raw, ok := strictBase64(strings.TrimPrefix(t.Wrap, "pq1."))
		if !ok || len(raw) != wrapLen {
			fail("%s: not a wrap", t.Name)
		}
		named := hex.EncodeToString(raw[8:headerLen])
		sameText(t.Name+": the key the wrap names", named, hex.EncodeToString(sum(publicKeys[t.Key])))
		if _, err := open(t.Wrap, readers[t.Key], t.Purpose, t.Context); err != nil {
			fail("%s: doesn't open for its own key: %v", t.Name, err)
		}
		kept := named == t.StoredSha256
		if kept != t.Sealed || kept != (t.RefusedAt == nil) {
			fail("%s: sealed is %v", t.Name, kept)
		}
		checks++
	}

	// A helping device still holding its key: a MAC under the approval key.
	aliveMac := func(approvalKey []byte, entryID string, challenge []byte) []byte {
		m := hmac.New(sha256.New, approvalKey)
		m.Write([]byte(d.AliveLabel + "\x00" + entryID + "\x00"))
		m.Write(challenge)
		return m.Sum(nil)
	}
	al := v.Alive
	alEntry := entries[al.Entry]
	same("the alive MAC", aliveMac(unhex(alEntry.ApprovalKey), alEntry.ID, mustB64("alive challenge", al.Challenge)), mustB64("alive MAC", al.Mac))
	for _, x := range al.Refusals {
		e := entries[x.Entry]
		if hmac.Equal(aliveMac(unhex(e.ApprovalKey), e.ID, mustB64(x.Name, x.Challenge)), mustB64("alive MAC", al.Mac)) {
			fail("alive: %s: matches", x.Name)
		}
		checks++
	}

	// Ben's key change, and Cleo's replaced helper key.
	kc := v.KeyChange
	same("key change: the new user key", unhex(kc.Entry.UserKey), unhex(kc.NewUserKey))
	sameText("key change: the account's key stays", keyHashFrom(unhex(kc.NewUserKey), kc.AccountPrivateForm), cleo.PersonKeySha256)
	checkEntry(kc.Entry)
	for _, x := range kc.Refusals {
		_, err := openType2(x.KeyWrap, recoveryKey(unhex(x.HelperHalf), unhex(x.ServerHalf), x.EntryID, x.PersonID))
		if x.RefusedAt != "mac" || !errors.Is(err, errMAC) {
			fail("key change: %s: not refused at its MAC", x.Name)
		}
		checks++
	}
	checkEntry(v.ReplacedHelperKey)
	if v.ReplacedHelperKey.HelperKey == cleo.HelperKey || v.ReplacedHelperKey.HelperID != cleo.HelperID {
		fail("the replaced helper key is Cleo's new one")
	}
	sameText("the replaced key was checked", v.Confirms[1].HelperKeySha256, v.ReplacedHelperKey.HelperKeySha256)

	// Each device's order rules.
	for _, o := range v.Order {
		switch o.Role {
		case "typer":
			runTyper(o.Name, o.Protocol, o.ID, o.Events, d.NumberLabel, d.ConfirmLabel, publicKeys)
		case "shower":
			runShower(o.Name, o.Events)
		default:
			fail("%s: no role %q", o.Name, o.Role)
		}
	}

	for _, x := range v.Refusals {
		me, ok := readers[x.Reader]
		if !ok {
			fail("%s: no key %q", x.Name, x.Reader)
		}
		_, err := open(x.Wrap, me, x.Purpose, x.Context)
		var why refused
		if !errors.As(err, &why) {
			fail("%s: opened", x.Name)
		}
		if why.at != x.RefusedAt || x.Outcome != "damaged" {
			fail("%s: refused at %s, not %s", x.Name, why.at, x.RefusedAt)
		}
		checks++
	}

	for _, x := range v.Forms.HelperHalves {
		if wrapHeaderForm(x.Value, 7, publicKeys[x.HelperKey]) != x.Valid {
			fail("helper's half form %q", x.Name)
		}
		checks++
	}
	for _, x := range v.Forms.HandOffs {
		if wrapHeaderForm(x.Value, 8, publicKeys[x.Request]) != x.Valid {
			fail("hand-off form %q", x.Name)
		}
		checks++
	}
	for _, x := range v.Forms.ThirtyTwoBytes {
		b, ok := strictBase64(x.Value)
		if (ok && len(b) == 32) != x.Valid {
			fail("32-byte form %q", x.Name)
		}
		checks++
	}
}
