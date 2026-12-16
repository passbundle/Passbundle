// The independent checker for getting back into a personal account
// (DESIGN.md, "Getting back into a personal account"): Go's own standard
// library (crypto/hkdf, crypto/hpke, crypto/mlkem, crypto/aes, crypto/hmac,
// crypto/sha256), written by other people than the vector makers' Node and
// our implementations (the core's Rust, the web clients' TypeScript, and the
// server's Rust).
//
//	go run . <docs/vectors> <eff-large.txt>
//
// checks every value in recovery-code-v1.json (the words made from random
// bytes, typed forms read back or refused, the proof, its hash, the key and
// the wrap of the user key, the user key proof, and the two-step recovery
// code's hash) and in recovery-helpers-v1.json (the hybrid keys from their
// seeds, each helper's half opened with crypto/hpke and made again from its
// randomness, the server's half sealed and opened, the recovery key, the
// key wrap, the person's record of whose key they checked, the number and
// its commitment, the hand-off, the user key recovered from them, what must
// be refused, a family's tag, and the forms the server takes). The rules
// for opening a wrap are written here from DESIGN.md ("Quantum-safe
// encryption", "Formats"), as check-hybrid/ has them.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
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

// The recovery code.

type codeFile struct {
	Version  int `json:"version"`
	WordList struct {
		Words   int `json:"words"`
		PerCode int `json:"perCode"`
		Limit   int `json:"limit"`
	} `json:"wordList"`
	Derivation struct {
		Salt             string `json:"salt"`
		ProofInfo        string `json:"proofInfo"`
		ProofBytes       int    `json:"proofBytes"`
		WrapInfo         string `json:"wrapInfo"`
		WrapKeyBytes     int    `json:"wrapKeyBytes"`
		UserKeyProofSalt string `json:"userKeyProofSalt"`
		TwoStepLabel     string `json:"twoStepLabel"`
	} `json:"derivation"`
	Generation []struct {
		Name       string `json:"name"`
		Randomness string `json:"randomness"`
		Takes      []struct {
			Value    int  `json:"value"`
			Accepted bool `json:"accepted"`
			Index    *int `json:"index"`
		} `json:"takes"`
		Words []string `json:"words"`
		Code  string   `json:"code"`
	} `json:"generation"`
	Typed []struct {
		Name      string `json:"name"`
		Typed     string `json:"typed"`
		Canonical string `json:"canonical"`
		RefusedAt string `json:"refusedAt"`
		Position  int    `json:"position"`
		Count     *int   `json:"count"`
	} `json:"typed"`
	Codes []struct {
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
	} `json:"codes"`
	WrongKeys []struct {
		Name      string `json:"name"`
		Wrap      string `json:"wrap"`
		WrapKey   string `json:"wrapKey"`
		RefusedAt string `json:"refusedAt"`
	} `json:"wrongKeys"`
	Forms struct {
		Proofs []form `json:"proofs"`
		Wraps  []form `json:"wraps"`
	} `json:"forms"`
	UserKeyProofs []struct {
		Name      string `json:"name"`
		UserID    string `json:"userId"`
		UserKey   string `json:"userKey"`
		Proof     string `json:"proof"`
		ProofHash string `json:"proofHash"`
	} `json:"userKeyProofs"`
	UserKeyProofRefusals []struct {
		Name    string `json:"name"`
		Proof   string `json:"proof"`
		Against string `json:"against"`
	} `json:"userKeyProofRefusals"`
	TwoStep struct {
		Codes []struct {
			Name      string `json:"name"`
			Typed     string `json:"typed"`
			Canonical string `json:"canonical"`
			Stored    string `json:"stored"`
		} `json:"codes"`
		Other struct {
			Typed  string `json:"typed"`
			Stored string `json:"stored"`
		} `json:"other"`
	} `json:"twoStep"`
}

type form struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Valid bool   `json:"valid"`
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

var nonWord = regexp.MustCompile(`[^a-z-]+`)

// What a person typed, read back as DESIGN.md says: anything outside ASCII
// is refused; letters are lowercased; runs of other ASCII characters
// separate words; each word must be on the list, and there must be 12.
func readTyped(set map[string]bool, typed string) (canonical, refusedAt string, position, count int) {
	for _, r := range typed {
		if r > 0x7f {
			return "", "character", 0, 0
		}
	}
	tokens := []string{}
	for _, t := range nonWord.Split(strings.ToLower(typed), -1) {
		if t != "" {
			tokens = append(tokens, t)
		}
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
		d.WrapKeyBytes != 64 || d.UserKeyProofSalt != "passbundle user key proof v1" || d.TwoStepLabel != "passbundle two-step recovery code v1" {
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

	proofHashes := map[string][]byte{}
	for _, p := range v.UserKeyProofs {
		proof := must(hkdf.Key(sha256.New, unhex(p.UserKey), []byte(d.UserKeyProofSalt), p.UserID, 32))
		same(p.Name+" user key proof", proof, mustB64(p.Name, p.Proof))
		same(p.Name+" user key proof's hash", sum(proof), mustB64(p.Name, p.ProofHash))
		proofHashes[p.Name] = sum(proof)
	}
	for _, r := range v.UserKeyProofRefusals {
		if bytes.Equal(sum(mustB64(r.Name, r.Proof)), proofHashes[r.Against]) {
			fail("%s: matches %s", r.Name, r.Against)
		}
		checks++
	}

	twoStep := func(typed string) (string, string) {
		canonical := strings.ToLower(regexp.MustCompile(`[\s-]+`).ReplaceAllString(typed, ""))
		return canonical, "h1." + b64(sum([]byte(d.TwoStepLabel), []byte{0}, []byte(canonical)))
	}
	for _, c := range v.TwoStep.Codes {
		canonical, stored := twoStep(c.Typed)
		sameText(c.Name+": canonical", canonical, c.Canonical)
		sameText(c.Name+": stored", stored, c.Stored)
		sameText(c.Name+": one hash for every typed form", stored, v.TwoStep.Codes[0].Stored)
	}
	_, other := twoStep(v.TwoStep.Other.Typed)
	sameText("another two-step code", other, v.TwoStep.Other.Stored)
	if other == v.TwoStep.Codes[0].Stored {
		fail("two two-step codes, one hash")
	}
}

// A recovery code's wrap as the server takes it: a type 2 string of a
// 64-byte key, so an 80-byte ciphertext.
func wrapForm(text string) bool {
	_, ct, _, ok := type2Parts(text)
	return ok && len(ct) == 80
}

// Helpers.

type kemPart struct {
	From         string `json:"from"`
	Randomness   string `json:"randomness"`
	Enc          string `json:"enc"`
	SharedSecret string `json:"sharedSecret"`
}

type hybridWrap struct {
	Purpose int      `json:"purpose"`
	Context []string `json:"context"`
	Info    string   `json:"info"`
	Aad     string   `json:"aad"`
	Kem     kemPart  `json:"kem"`
	Hpke    struct {
		Key       string `json:"key"`
		BaseNonce string `json:"baseNonce"`
	} `json:"hpke"`
	Wrap string `json:"wrap"`
}

type numberInputs struct {
	Name             string `json:"name"`
	RequestID        string `json:"requestId"`
	RequestKey       string `json:"requestKey"`
	RequestKeySha256 string `json:"requestKeySha256"`
	Helper           string `json:"helper"`
	HelperID         string `json:"helperId"`
	Round            int    `json:"round"`
	AskerNonce       string `json:"askerNonce"`
	Commitment       string `json:"commitment"`
	HelperNonce      string `json:"helperNonce"`
	Hash             string `json:"hash"`
	Number           string `json:"number"`
	Why              string `json:"why"`
}

type helpersFile struct {
	Suite struct {
		Format    int    `json:"format"`
		Kem       int    `json:"kem"`
		Kdf       int    `json:"kdf"`
		Aead      int    `json:"aead"`
		WrapBytes int    `json:"wrapBytes"`
		Prefix    string `json:"prefix"`
	} `json:"suite"`
	Purposes []struct {
		Purpose int    `json:"purpose"`
		Name    string `json:"name"`
		Info    string `json:"info"`
	} `json:"purposes"`
	Derivation struct {
		HelperSalt       string `json:"helperSalt"`
		NumberLabel      string `json:"numberLabel"`
		ServerLabel      string `json:"serverLabel"`
		FamilySalt       string `json:"familySalt"`
		PinLabel         string `json:"pinLabel"`
		UserKeyProofSalt string `json:"userKeyProofSalt"`
	} `json:"derivation"`
	Server struct {
		Secret string `json:"secret"`
		Key    string `json:"key"`
	} `json:"server"`
	Keys []struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		ID        string `json:"id"`
		Seed      string `json:"seed"`
		PublicKey string `json:"publicKey"`
		Sha256    string `json:"sha256"`
	} `json:"keys"`
	Entries []struct {
		Name             string     `json:"name"`
		ID               string     `json:"id"`
		Kind             string     `json:"kind"`
		Organization     *string    `json:"organization"`
		UserID           string     `json:"userId"`
		UserKey          string     `json:"userKey"`
		Helper           string     `json:"helper"`
		HelperID         string     `json:"helperId"`
		HelperHalf       string     `json:"helperHalf"`
		HelperHalfWrap   hybridWrap `json:"helperHalfWrap"`
		ServerHalf       string     `json:"serverHalf"`
		ServerHalfSealed struct {
			Nonce  string `json:"nonce"`
			Aad    string `json:"aad"`
			Sealed string `json:"sealed"`
		} `json:"serverHalfSealed"`
		RecoveryKey string `json:"recoveryKey"`
		KeyWrapIV   string `json:"keyWrapIv"`
		KeyWrap     string `json:"keyWrap"`
		Pin         struct {
			IV        string `json:"iv"`
			Plaintext string `json:"plaintext"`
			Sealed    string `json:"sealed"`
		} `json:"pin"`
	} `json:"entries"`
	Numbers        []numberInputs `json:"numbers"`
	NumberRefusals []numberInputs `json:"numberRefusals"`
	NumberDiffers  []numberInputs `json:"numberDiffers"`
	HandOff        struct {
		hybridWrap
		Name      string `json:"name"`
		Entry     string `json:"entry"`
		Recipient string `json:"recipient"`
		Key       string `json:"key"`
	} `json:"handOff"`
	Recovery struct {
		RequestID        string `json:"requestId"`
		HandOff          string `json:"handOff"`
		ServerHalf       string `json:"serverHalf"`
		KeyWrap          string `json:"keyWrap"`
		EntryID          string `json:"entryId"`
		UserID           string `json:"userId"`
		RecoveryKey      string `json:"recoveryKey"`
		UserKey          string `json:"userKey"`
		UserKeyProofHash string `json:"userKeyProofHash"`
	} `json:"recovery"`
	HalvesAlone []struct {
		Name       string `json:"name"`
		HelperHalf string `json:"helperHalf"`
		ServerHalf string `json:"serverHalf"`
		EntryID    string `json:"entryId"`
		KeyWrap    string `json:"keyWrap"`
		RefusedAt  string `json:"refusedAt"`
	} `json:"halvesAlone"`
	ServerHalfRefusals []struct {
		Name    string `json:"name"`
		Sealed  string `json:"sealed"`
		EntryID string `json:"entryId"`
		UserID  string `json:"userId"`
		Secret  string `json:"secret"`
	} `json:"serverHalfRefusals"`
	FamilyTags struct {
		OrganizationID  string `json:"organizationId"`
		OrganizationKey string `json:"organizationKey"`
		TagKey          string `json:"tagKey"`
		Tags            []struct {
			Name           string `json:"name"`
			OwnerID        string `json:"ownerId"`
			OwnerKey       string `json:"ownerKey"`
			OwnerKeySha256 string `json:"ownerKeySha256"`
			Tag            string `json:"tag"`
		} `json:"tags"`
		Refusals []struct {
			Name            string `json:"name"`
			Tag             string `json:"tag"`
			OwnerID         string `json:"ownerId"`
			OwnerKeySha256  string `json:"ownerKeySha256"`
			OrganizationID  string `json:"organizationId"`
			OrganizationKey string `json:"organizationKey"`
		} `json:"refusals"`
	} `json:"familyTags"`
	Refusals []struct {
		Name      string   `json:"name"`
		Wrap      string   `json:"wrap"`
		Reader    string   `json:"reader"`
		Purpose   int      `json:"purpose"`
		Context   []string `json:"context"`
		RefusedAt string   `json:"refusedAt"`
		Outcome   string   `json:"outcome"`
	} `json:"refusals"`
	Forms struct {
		HelperHalves []struct {
			Name   string `json:"name"`
			Value  string `json:"value"`
			Helper string `json:"helper"`
			Valid  bool   `json:"valid"`
		} `json:"helperHalves"`
		HandOffs []struct {
			Name    string `json:"name"`
			Value   string `json:"value"`
			Request string `json:"request"`
			Valid   bool   `json:"valid"`
		} `json:"handOffs"`
		Nonces []form `json:"nonces"`
	} `json:"forms"`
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
	r, err := hpke.NewRecipient(raw[headerLen:headerLen+encLen], me.sk, kdf, aead, info(purpose))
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

func checkWrap(what string, w hybridWrap, me reader, key []byte) {
	raw, ok := strictBase64(strings.TrimPrefix(w.Wrap, "pq1."))
	if !ok || len(raw) != wrapLen || len(w.Wrap) != 2384 {
		fail("%s: a wrap is 1,785 bytes, 2,384 characters", what)
	}
	same(what+": info", info(w.Purpose), unhex(w.Info))
	same(what+": aad", aad(raw[:headerLen], w.Context), unhex(w.Aad))
	same(what+": enc", raw[headerLen:headerLen+encLen], unhex(w.Kem.Enc))
	ss, enc := encapsDerand(me.publicKey[3:], unhex(w.Kem.Randomness))
	same(what+": enc from its randomness", enc, unhex(w.Kem.Enc))
	same(what+": shared secret from its randomness", ss, unhex(w.Kem.SharedSecret))
	got, err := open(w.Wrap, me, w.Purpose, w.Context)
	if err != nil {
		fail("%s: %v", what, err)
	}
	same(what, got, key)
}

// The server's half: AES-256-GCM under the key from the server's secret,
// "v2." and the base64 of the 12-byte nonce, the ciphertext, and the tag.
func sealServer(key, nonce, ad, plaintext []byte) string {
	g := must(cipher.NewGCM(must(aes.NewCipher(key))))
	return "v2." + b64(append(append([]byte{}, nonce...), g.Seal(nil, nonce, plaintext, ad)...))
}

func openServer(key, ad []byte, sealed string) ([]byte, bool) {
	rest, found := strings.CutPrefix(sealed, "v2.")
	raw, ok := strictBase64(rest)
	if !found || !ok || len(raw) < 12+16 {
		return nil, false
	}
	g := must(cipher.NewGCM(must(aes.NewCipher(key))))
	out, err := g.Open(nil, raw[:12], raw[12:], ad)
	return out, err == nil
}

func serverAad(entryID, userID string) []byte {
	return []byte("recovery helper half\x00entry " + entryID + "\x00user " + userID)
}

// The number: SHA-256 over a label, "number", the request's id, the
// helper's id, the round, the request key's SHA-256, and both nonces; its
// first 8 bytes, big-endian, by 90, plus 10.
func number(n numberInputs, label string) (hash []byte, text string) {
	hash = sum([]byte(label+"\x00number\x00"+n.RequestID+"\x00"+n.HelperID+"\x00"), []byte{byte(n.Round)},
		unhex(n.RequestKeySha256), mustB64("asker's nonce", n.AskerNonce), mustB64("helper's nonce", n.HelperNonce))
	return hash, strconv.FormatUint(10+binary.BigEndian.Uint64(hash[:8])%90, 10)
}

func commitment(n numberInputs, label string) []byte {
	return sum([]byte(label+"\x00commit\x00"+n.RequestID+"\x00"), []byte{byte(n.Round)},
		unhex(n.RequestKeySha256), mustB64("asker's nonce", n.AskerNonce))
}

func familyTag(orgKey []byte, salt, orgID, ownerID string, ownerKeyHash []byte) (key []byte, tag string) {
	key = must(hkdf.Key(sha256.New, orgKey, []byte(salt), orgID, 32))
	m := hmac.New(sha256.New, key)
	m.Write([]byte("owner\x00" + orgID + "\x00" + ownerID + "\x00"))
	m.Write(ownerKeyHash)
	return key, "v1." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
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
	if d.HelperSalt != "passbundle recovery helper v1" || d.NumberLabel != "passbundle helper number v1" ||
		d.ServerLabel != "passbundle recovery helper halves v1" || d.FamilySalt != "passbundle family helpers v1" ||
		d.PinLabel != "passbundle helper pin v1" || d.UserKeyProofSalt != "passbundle user key proof v1" {
		fail("helpers: the derivation's labels")
	}

	readers := map[string]reader{}
	publicKeys := map[string][]byte{}
	for _, k := range v.Keys {
		me := readerFromSeed(unhex(k.Seed))
		readers[k.Name] = me
		pub := mustB64(k.Name+"'s public key", k.PublicKey)
		same(k.Name+"'s public key from its seed", pub, me.publicKey)
		same(k.Name+"'s SHA-256", sum(pub), unhex(k.Sha256))
		publicKeys[k.Name] = pub
	}

	secret := mustB64("the server's secret", v.Server.Secret)
	serverKey := must(hkdf.Key(sha256.New, secret, nil, d.ServerLabel, 32))
	same("the server's key for helpers' halves", serverKey, unhex(v.Server.Key))

	recoveryKey := func(helperHalf, serverHalf []byte, entryID, userID string) []byte {
		return must(hkdf.Key(sha256.New, append(append([]byte{}, helperHalf...), serverHalf...), []byte(d.HelperSalt), entryID+"\x00"+userID, 64))
	}
	entries := map[string]int{}
	for i, e := range v.Entries {
		entries[e.Name] = i
		me, ok := readers[e.Helper]
		if !ok || v.Keys[indexOf(v, e.Helper)].ID != e.HelperID {
			fail("%s: no key for its helper", e.Name)
		}
		if e.HelperHalfWrap.Purpose != 7 {
			fail("%s: a helper's half is purpose 7", e.Name)
		}
		want := []string{e.ID, e.UserID, e.HelperID}
		if strings.Join(e.HelperHalfWrap.Context, "|") != strings.Join(want, "|") {
			fail("%s: the context is the entry, the person, and the helper", e.Name)
		}
		helperHalf := unhex(e.HelperHalf)
		serverHalf := unhex(e.ServerHalf)
		if len(helperHalf) != 64 || len(serverHalf) != 64 {
			fail("%s: each half is 64 bytes", e.Name)
		}
		checkWrap(e.Name+": the helper's half", e.HelperHalfWrap, me, helperHalf)
		if !wrapHeaderForm(e.HelperHalfWrap.Wrap, 7, publicKeys[e.Helper]) {
			fail("%s: not in the form the server takes", e.Name)
		}

		ad := serverAad(e.ID, e.UserID)
		same(e.Name+": the server half's associated data", ad, unhex(e.ServerHalfSealed.Aad))
		sameText(e.Name+": the server's half sealed", sealServer(serverKey, unhex(e.ServerHalfSealed.Nonce), ad, serverHalf), e.ServerHalfSealed.Sealed)
		opened, ok := openServer(serverKey, ad, e.ServerHalfSealed.Sealed)
		if !ok {
			fail("%s: the server's half doesn't open", e.Name)
		}
		same(e.Name+": the server's half", opened, serverHalf)

		k := recoveryKey(helperHalf, serverHalf, e.ID, e.UserID)
		same(e.Name+": the recovery key", k, unhex(e.RecoveryKey))
		userKey := unhex(e.UserKey)
		same(e.Name+": the key wrap opens to the user key", must(openType2(e.KeyWrap, k)), userKey)
		sameText(e.Name+": the key wrap made again", makeType2(k, unhex(e.KeyWrapIV), userKey), e.KeyWrap)

		pin := append([]byte(d.PinLabel+"\x00"+e.ID+"\x00"+e.HelperID+"\x00"), sum(publicKeys[e.Helper])...)
		same(e.Name+": the pin's plaintext", pin, unhex(e.Pin.Plaintext))
		same(e.Name+": the pin opens", must(openType2(e.Pin.Sealed, userKey)), pin)
		sameText(e.Name+": the pin made again", makeType2(userKey, unhex(e.Pin.IV), pin), e.Pin.Sealed)
		if (e.Kind == "family") != (e.Organization != nil) || (e.Kind != "family" && e.Kind != "named") {
			fail("%s: a family entry names its family, and only it", e.Name)
		}
	}

	for _, n := range v.Numbers {
		if n.Round < 1 || n.Round > 3 {
			fail("%s: rounds are 1 to 3", n.Name)
		}
		same(n.Name+": the request key's hash", sum(publicKeys[n.RequestKey]), unhex(n.RequestKeySha256))
		same(n.Name+": the commitment", commitment(n, d.NumberLabel), mustB64("commitment", n.Commitment))
		hash, text := number(n, d.NumberLabel)
		same(n.Name+": the number's hash", hash, unhex(n.Hash))
		sameText(n.Name+": the number", text, n.Number)
		if len(text) != 2 {
			fail("%s: two digits", n.Name)
		}
	}
	for _, r := range v.NumberRefusals {
		if r.Why != "commitment" || bytes.Equal(commitment(r, d.NumberLabel), mustB64("commitment", r.Commitment)) {
			fail("%s: the commitment matches", r.Name)
		}
		checks++
	}
	for _, r := range v.NumberDiffers {
		_, text := number(r, d.NumberLabel)
		sameText(r.Name, text, r.Number)
		if text == v.Numbers[0].Number {
			fail("%s: the same number as the request's", r.Name)
		}
	}

	h := v.HandOff
	if h.Purpose != 8 {
		fail("the hand-off is purpose 8")
	}
	cleo := v.Entries[entries[h.Entry]]
	if strings.Join(h.Context, "|") != strings.Join([]string{v.Recovery.RequestID, cleo.UserID, cleo.HelperID}, "|") {
		fail("the hand-off's context is the request, the person, and the helper")
	}
	checkWrap(h.Name, h.hybridWrap, readers[h.Recipient], unhex(h.Key))
	same("the hand-off carries the helper's half", unhex(h.Key), unhex(cleo.HelperHalf))
	if !wrapHeaderForm(h.Wrap, 8, publicKeys[h.Recipient]) {
		fail("the hand-off isn't in the form the server takes")
	}

	r := v.Recovery
	helperHalf, err := open(r.HandOff, readers[h.Recipient], 8, h.Context)
	if err != nil {
		fail("recovery: the hand-off: %v", err)
	}
	k := recoveryKey(helperHalf, unhex(r.ServerHalf), r.EntryID, r.UserID)
	same("recovery: the recovery key", k, unhex(r.RecoveryKey))
	userKey := must(openType2(r.KeyWrap, k))
	same("recovery: the user key", userKey, unhex(r.UserKey))
	proof := must(hkdf.Key(sha256.New, userKey, []byte(d.UserKeyProofSalt), r.UserID, 32))
	same("recovery: the user key proof's hash", sum(proof), mustB64("user key proof hash", r.UserKeyProofHash))

	for _, a := range v.HalvesAlone {
		_, err := openType2(a.KeyWrap, recoveryKey(unhex(a.HelperHalf), unhex(a.ServerHalf), a.EntryID, r.UserID))
		if a.RefusedAt != "mac" || !errors.Is(err, errMAC) {
			fail("%s: not refused at its MAC", a.Name)
		}
		checks++
	}
	otherKey := must(hkdf.Key(sha256.New, bytes.Repeat([]byte{0x11}, 32), nil, d.ServerLabel, 32))
	for _, s := range v.ServerHalfRefusals {
		key := serverKey
		if s.Secret == "another" {
			key = otherKey
		}
		if _, ok := openServer(key, serverAad(s.EntryID, s.UserID), s.Sealed); ok {
			fail("%s: opened", s.Name)
		}
		checks++
	}

	f := v.FamilyTags
	for _, t := range f.Tags {
		same(t.Name+": the owner's key hash", sum(publicKeys[t.OwnerKey]), unhex(t.OwnerKeySha256))
		key, tag := familyTag(unhex(f.OrganizationKey), d.FamilySalt, f.OrganizationID, t.OwnerID, unhex(t.OwnerKeySha256))
		same(t.Name+": the family's tag key", key, unhex(f.TagKey))
		sameText(t.Name+": the tag", tag, t.Tag)
	}
	for _, x := range f.Refusals {
		_, tag := familyTag(unhex(x.OrganizationKey), d.FamilySalt, x.OrganizationID, x.OwnerID, unhex(x.OwnerKeySha256))
		if hmac.Equal([]byte(tag), []byte(x.Tag)) {
			fail("%s: matches", x.Name)
		}
		checks++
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
		if wrapHeaderForm(x.Value, 7, publicKeys[x.Helper]) != x.Valid {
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
	for _, x := range v.Forms.Nonces {
		b, ok := strictBase64(x.Value)
		if (ok && len(b) == 32) != x.Valid {
			fail("nonce form %q", x.Name)
		}
		checks++
	}
}

func indexOf(v helpersFile, name string) int {
	for i, k := range v.Keys {
		if k.Name == name {
			return i
		}
	}
	fail("no key %q", name)
	return -1
}
