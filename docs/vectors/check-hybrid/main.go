// The independent checker for the hybrid wrap (DESIGN.md, "Quantum-safe
// encryption"): Go's own standard library (crypto/hpke, crypto/mlkem,
// crypto/ecdh, crypto/sha3), written by other people than both of our
// implementations (the core's Rust and the web clients' TypeScript).
//
//	go run . check <docs/vectors> <eff-large.txt>
//
// checks every value in the official vectors (official/), every key,
// wrap, refusal, and form in hybrid-wrap-v1.json, opening each wrap with
// crypto/hpke under the opening rules written here from DESIGN.md, every
// proof, refusal, and form in join-proofs-v2.json, every value in
// recovery-at-unlock-v2.json (recovery.go), every key, phrase, approval, and
// refusal in device-approval-v2.json and device-signin-v2.json
// (device_approval.go), every value in legacy-contacts-v1.json
// (legacy_contacts.go), the agent's session key, and every message in
// native-messaging-v2.json.
//
//	go run . fresh <docs/vectors/hybrid-wrap-v1.json> <out.json>
//
// makes a new wrap of each of the vectors' wraps, with Go's own random
// encapsulation, for the core's and the web clients' tests to open (Tier 1
// runs both).
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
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
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	format       = 1
	kemID        = 0x0051
	kdfID        = 0x0002
	aeadID       = 0x0002
	publicKeyLen = 1668
	wrapLen      = 1785
	headerLen    = 40
	encLen       = 1665
	label        = "MLKEM1024-P384"
)

var purposes = map[int]string{
	1: "organization key",
	2: "account recovery",
	3: "legacy contact",
	4: "sign-in approval",
	5: "agent session",
	6: "trusted device",
}

var (
	kem      = hpke.MLKEM1024P384()
	kdf      = hpke.HKDFSHA384()
	aead     = hpke.AES256GCM()
	checks   = 0
	base64Re = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "check" {
		check(os.Args[2], os.Args[3])
		fmt.Printf("Every value checked with %s's crypto/hpke: %d checks.\n", runtime.Version(), checks)
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "fresh" {
		n := fresh(os.Args[2], os.Args[3])
		fmt.Printf("%d new wraps made with %s's crypto/hpke, in %s.\n", n, runtime.Version(), os.Args[3])
		return
	}
	fmt.Fprintln(os.Stderr, "check-hybrid check <docs/vectors> <eff-large.txt>\ncheck-hybrid fresh <hybrid-wrap-v1.json> <out.json>")
	os.Exit(2)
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

func same(what string, got, want []byte) {
	if !bytes.Equal(got, want) {
		fail("%s: got %x, want %x", what, got, want)
	}
	checks++
}

func readJSON(path string, v any) {
	data := must(os.ReadFile(path))
	if err := json.Unmarshal(data, v); err != nil {
		fail("%s: %v", path, err)
	}
}

// The KEM's shared secret, composed here from crypto/mlkem and crypto/ecdh
// (draft-irtf-cfrg-hybrid-kems-12, the CG framework's C2PRI combiner), so the
// official KEM vectors are checked apart from crypto/hpke's own composition.
func combine(ssPQ, ssT, ctT, ekT []byte) []byte {
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssT)
	h.Write(ctT)
	h.Write(ekT)
	h.Write([]byte(label))
	return h.Sum(nil)
}

type a6File struct {
	Vectors []struct {
		Mode            int      `json:"mode"`
		KemID           int      `json:"kem_id"`
		KdfID           int      `json:"kdf_id"`
		AeadID          int      `json:"aead_id"`
		Info            string   `json:"info"`
		IkmE            string   `json:"ikmE"`
		IkmR            string   `json:"ikmR"`
		PkRm            string   `json:"pkRm"`
		SkRm            string   `json:"skRm"`
		Enc             string   `json:"enc"`
		SharedSecret    string   `json:"shared_secret"`
		SequenceNumber  []int    `json:"sequence_number"`
		Pt              []string `json:"pt"`
		Aad             []string `json:"aad"`
		Ct              []string `json:"ct"`
		ExporterContext []string `json:"exporter_context"`
		L               []int    `json:"L"`
		ExportedValue   []string `json:"exported_value"`
	} `json:"vectors"`
}

type b3File struct {
	Vectors []struct {
		Seed               string `json:"seed"`
		Randomness         string `json:"randomness"`
		EncapsulationKey   string `json:"encapsulation_key"`
		DecapsulationKey   string `json:"decapsulation_key"`
		DecapsulationKeyPQ string `json:"decapsulation_key_pq"`
		DecapsulationKeyT  string `json:"decapsulation_key_t"`
		Ciphertext         string `json:"ciphertext"`
		SharedSecret       string `json:"shared_secret"`
	} `json:"vectors"`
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

func must2(a, b []byte, err error) ([]byte, []byte) {
	if err != nil {
		fail("%v", err)
	}
	return a, b
}

func checkOfficial(dir string) {
	var a6 a6File
	readJSON(filepath.Join(dir, "official", "hpke-pq-05-a6.json"), &a6)
	if len(a6.Vectors) != 1 {
		fail("A.6 has one vector")
	}
	v := a6.Vectors[0]
	if v.Mode != 0 || v.KemID != kemID || v.KdfID != kdfID || v.AeadID != aeadID {
		fail("A.6 isn't base mode with MLKEM1024-P384, HKDF-SHA384, AES-256-GCM")
	}
	derived := must(kem.DeriveKeyPair(unhex(v.IkmR)))
	same("A.6 skRm from ikmR", must(derived.Bytes()), unhex(v.SkRm))
	sk := must(kem.NewPrivateKey(unhex(v.SkRm)))
	same("A.6 pkRm from skRm", sk.PublicKey().Bytes(), unhex(v.PkRm))
	ss, enc := encapsDerand(unhex(v.PkRm), unhex(v.IkmE))
	same("A.6 enc from ikmE", enc, unhex(v.Enc))
	same("A.6 shared_secret from ikmE", ss, unhex(v.SharedSecret))
	r := must(hpke.NewRecipient(unhex(v.Enc), sk, kdf, aead, unhex(v.Info)))
	for i, seq := range v.SequenceNumber {
		if seq != i {
			fail("A.6's encryptions aren't in order")
		}
		same(fmt.Sprintf("A.6 encryption %d", seq), must(r.Open(unhex(v.Aad[i]), unhex(v.Ct[i]))), unhex(v.Pt[i]))
	}
	for i, c := range v.ExporterContext {
		same(fmt.Sprintf("A.6 export %d", i), must(r.Export(string(unhex(c)), v.L[i])), unhex(v.ExportedValue[i]))
	}

	var b3 b3File
	readJSON(filepath.Join(dir, "official", "concrete-hybrid-kems-04-b3.json"), &b3)
	if len(b3.Vectors) != 10 {
		fail("B.3 has ten vectors")
	}
	for i, v := range b3.Vectors {
		name := fmt.Sprintf("B.3 vector %d", i+1)
		seed := unhex(v.Seed)
		same(name+" decapsulation key", unhex(v.DecapsulationKey), seed)
		sk := must(kem.NewPrivateKey(seed))
		same(name+" encapsulation key", sk.PublicKey().Bytes(), unhex(v.EncapsulationKey))
		expanded := make([]byte, 64+48)
		x := sha3.NewSHAKE256()
		x.Write(seed)
		x.Read(expanded)
		same(name+" decapsulation_key_pq", expanded[:64], unhex(v.DecapsulationKeyPQ))
		same(name+" decapsulation_key_t", expanded[64:], unhex(v.DecapsulationKeyT))
		ss, ct := encapsDerand(unhex(v.EncapsulationKey), unhex(v.Randomness))
		same(name+" ciphertext", ct, unhex(v.Ciphertext))
		same(name+" shared secret", ss, unhex(v.SharedSecret))
		// Decapsulation, composed from the parts.
		dkPQ := must(mlkem.NewDecapsulationKey1024(unhex(v.DecapsulationKeyPQ)))
		ssPQ := must(dkPQ.Decapsulate(ct[:mlkem.CiphertextSize1024]))
		dkT := must(ecdh.P384().NewPrivateKey(unhex(v.DecapsulationKeyT)))
		ctT := must(ecdh.P384().NewPublicKey(ct[mlkem.CiphertextSize1024:]))
		ssT := must(dkT.ECDH(ctT))
		same(name+" decapsulated", combine(ssPQ, ssT, ctT.Bytes(), dkT.PublicKey().Bytes()), unhex(v.SharedSecret))
	}
}

type vectorsFile struct {
	Suite struct {
		Format         int    `json:"format"`
		Kem            int    `json:"kem"`
		Kdf            int    `json:"kdf"`
		Aead           int    `json:"aead"`
		PublicKeyBytes int    `json:"publicKeyBytes"`
		WrapBytes      int    `json:"wrapBytes"`
		Prefix         string `json:"prefix"`
	} `json:"suite"`
	Purposes []struct {
		Purpose int    `json:"purpose"`
		Name    string `json:"name"`
		Info    string `json:"info"`
	} `json:"purposes"`
	Keys []struct {
		Name             string   `json:"name"`
		Kind             string   `json:"kind"`
		ID               *string  `json:"id"`
		Seed             string   `json:"seed"`
		PublicKey        string   `json:"publicKey"`
		Sha256           string   `json:"sha256"`
		PrivateForm      string   `json:"privateForm"`
		PrivateFormKey   string   `json:"privateFormKey"`
		PrivateFormType2 string   `json:"privateFormType2"`
		Phrase           []string `json:"phrase"`
	} `json:"keys"`
	Wraps []struct {
		Name      string   `json:"name"`
		Purpose   int      `json:"purpose"`
		Recipient string   `json:"recipient"`
		Context   []string `json:"context"`
		Key       string   `json:"key"`
		Info      string   `json:"info"`
		Aad       string   `json:"aad"`
		Kem       struct {
			Randomness   string `json:"randomness"`
			Enc          string `json:"enc"`
			SharedSecret string `json:"sharedSecret"`
		} `json:"kem"`
		Wrap string `json:"wrap"`
	} `json:"wraps"`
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
		PublicKeys []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
			Valid bool   `json:"valid"`
		} `json:"publicKeys"`
		PrivateForms []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
			Valid bool   `json:"valid"`
		} `json:"privateForms"`
	} `json:"forms"`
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

type refused struct{ at string }

func (r refused) Error() string { return "refused at " + r.at }

// open follows DESIGN.md's order, all before decapsulating: `pq1.`,
// standard base64, then with at least 7 bytes the format and the suite
// (whatever the length), then 1,785 bytes for this suite, the purpose
// expected, the SHA-256 of the reader's own public key; then HPKE with the
// same info and aad, and the result is 64 bytes.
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

// Upstream's fingerprint phrase over the 1,668-byte key, 8 words.
func phrase(words []string, material string, key []byte) []string {
	prk := sha256.Sum256(key)
	m := hmac.New(sha256.New, prk[:])
	m.Write([]byte(material))
	m.Write([]byte{1})
	n := new(big.Int).SetBytes(m.Sum(nil))
	base := big.NewInt(int64(len(words)))
	out := []string{}
	for range 8 {
		mod := new(big.Int)
		n.DivMod(n, base, mod)
		out = append(out, words[mod.Int64()])
	}
	return out
}

func openType2(text string, key []byte) ([]byte, error) {
	iv, ct, mac, ok := type2Parts(text)
	if !ok || len(key) != 64 {
		return nil, errors.New("not a type 2 string")
	}
	m := hmac.New(sha256.New, key[32:])
	m.Write(iv)
	m.Write(ct)
	if !hmac.Equal(m.Sum(nil), mac) {
		return nil, errors.New("its MAC doesn't check out")
	}
	block := must(aes.NewCipher(key[:32]))
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > 16 || !bytes.Equal(out[len(out)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("bad padding")
	}
	return out[:len(out)-pad], nil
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

// The forms the server takes: a public key is base64 of 1,668 bytes, format
// 1 and the KEM id first; a private form is a type 2 string of 35 bytes (a
// 48-byte ciphertext).
func publicKeyForm(text string) bool {
	b, ok := strictBase64(text)
	return ok && len(b) == publicKeyLen && b[0] == format && binary.BigEndian.Uint16(b[1:3]) == kemID
}

func privateFormForm(text string) bool {
	_, ct, _, ok := type2Parts(text)
	return ok && len(ct) == 48
}

func check(dir, wordList string) {
	checkOfficial(dir)
	words := strings.Split(strings.TrimSpace(string(must(os.ReadFile(wordList)))), "\n")
	if len(words) != 7776 {
		fail("EFF's long list has 7,776 words, not %d", len(words))
	}
	var v vectorsFile
	readJSON(filepath.Join(dir, "hybrid-wrap-v1.json"), &v)
	if v.Suite.Format != format || v.Suite.Kem != kemID || v.Suite.Kdf != kdfID || v.Suite.Aead != aeadID ||
		v.Suite.PublicKeyBytes != publicKeyLen || v.Suite.WrapBytes != wrapLen || v.Suite.Prefix != "pq1." {
		fail("the vectors' suite isn't this one")
	}
	if len(v.Purposes) != len(purposes) {
		fail("six purposes")
	}
	for _, p := range v.Purposes {
		if purposes[p.Purpose] != p.Name {
			fail("purpose %d is %q", p.Purpose, purposes[p.Purpose])
		}
		same(fmt.Sprintf("purpose %d's info", p.Purpose), info(p.Purpose), unhex(p.Info))
	}

	readers := map[string]reader{}
	for _, k := range v.Keys {
		seed := unhex(k.Seed)
		me := readerFromSeed(seed)
		readers[k.Name] = me
		pub, ok := strictBase64(k.PublicKey)
		if !ok {
			fail("%s's public key isn't base64", k.Name)
		}
		same(k.Name+"'s public key", pub, me.publicKey)
		if !publicKeyForm(k.PublicKey) {
			fail("%s's public key isn't in the form the server takes", k.Name)
		}
		sum := sha256.Sum256(pub)
		same(k.Name+"'s SHA-256", sum[:], unhex(k.Sha256))
		same(k.Name+"'s private form", unhex(k.PrivateForm), append([]byte{format, kemID >> 8, kemID & 0xff}, seed...))
		if k.PrivateFormType2 != "" {
			same(k.Name+"'s private form as type 2", must(openType2(k.PrivateFormType2, unhex(k.PrivateFormKey))), unhex(k.PrivateForm))
			if !privateFormForm(k.PrivateFormType2) {
				fail("%s's private form isn't in the form the server takes", k.Name)
			}
		}
		if k.Phrase != nil {
			if k.ID == nil {
				fail("%s has a phrase but no id", k.Name)
			}
			same(k.Name+"'s phrase", []byte(strings.Join(phrase(words, *k.ID, pub), " ")), []byte(strings.Join(k.Phrase, " ")))
		}
	}

	for _, w := range v.Wraps {
		me, ok := readers[w.Recipient]
		if !ok {
			fail("%s: no key %q", w.Name, w.Recipient)
		}
		raw, _ := strictBase64(strings.TrimPrefix(w.Wrap, "pq1."))
		if len(raw) != wrapLen || len(w.Wrap) != 2384 {
			fail("%s: a wrap is 1,785 bytes, 2,384 characters", w.Name)
		}
		same(w.Name+": info", info(w.Purpose), unhex(w.Info))
		same(w.Name+": aad", aad(raw[:headerLen], w.Context), unhex(w.Aad))
		same(w.Name+": enc", raw[headerLen:headerLen+encLen], unhex(w.Kem.Enc))
		ss, enc := encapsDerand(me.publicKey[3:], unhex(w.Kem.Randomness))
		same(w.Name+": enc from its randomness", enc, unhex(w.Kem.Enc))
		same(w.Name+": shared secret from its randomness", ss, unhex(w.Kem.SharedSecret))
		key, err := open(w.Wrap, me, w.Purpose, w.Context)
		if err != nil {
			fail("%s: %v", w.Name, err)
		}
		same(w.Name, key, unhex(w.Key))
	}

	for _, r := range v.Refusals {
		me, ok := readers[r.Reader]
		if !ok {
			fail("%s: no key %q", r.Name, r.Reader)
		}
		_, err := open(r.Wrap, me, r.Purpose, r.Context)
		var why refused
		if !errors.As(err, &why) {
			fail("%s: opened", r.Name)
		}
		if why.at != r.RefusedAt {
			fail("%s: refused at %s, not %s", r.Name, why.at, r.RefusedAt)
		}
		outcome := "damaged"
		if why.at == "format" || why.at == "suite" {
			outcome = "newer"
		}
		if outcome != r.Outcome {
			fail("%s: %s, not %s", r.Name, outcome, r.Outcome)
		}
		checks++
	}

	for _, f := range v.Forms.PublicKeys {
		if publicKeyForm(f.Value) != f.Valid {
			fail("public key form %q: %v, not %v", f.Name, !f.Valid, f.Valid)
		}
		if f.Valid {
			b, _ := strictBase64(f.Value)
			must(kem.NewPublicKey(b[3:]))
		}
		checks++
	}
	checkJoinProofs(dir, v)
	checkRecovery(dir, v)
	checkDeviceApproval(dir, words, v)
	checkNativeMessaging(dir)
	checkLegacyContacts(dir, words, readers, v)

	for _, f := range v.Forms.PrivateForms {
		if privateFormForm(f.Value) != f.Valid {
			fail("private form %q: %v, not %v", f.Name, !f.Valid, f.Valid)
		}
		checks++
	}
}

type freshWrap struct {
	Name      string   `json:"name"`
	Purpose   int      `json:"purpose"`
	Recipient string   `json:"recipient"`
	Seed      string   `json:"seed"`
	PublicKey string   `json:"publicKey"`
	Context   []string `json:"context"`
	Key       string   `json:"key"`
	Wrap      string   `json:"wrap"`
}

func fresh(vectorsPath, outPath string) int {
	var v vectorsFile
	readJSON(vectorsPath, &v)
	seeds := map[string]string{}
	publicKeys := map[string]string{}
	for _, k := range v.Keys {
		seeds[k.Name] = k.Seed
		publicKeys[k.Name] = k.PublicKey
	}
	out := []freshWrap{}
	for _, w := range v.Wraps {
		pub, ok := strictBase64(publicKeys[w.Recipient])
		if !ok || len(pub) != publicKeyLen {
			fail("%s: no public key", w.Name)
		}
		pk := must(kem.NewPublicKey(pub[3:]))
		sum := sha256.Sum256(pub)
		header := []byte{format, kemID >> 8, kemID & 0xff, kdfID >> 8, kdfID & 0xff, aeadID >> 8, aeadID & 0xff, byte(w.Purpose)}
		header = append(header, sum[:]...)
		enc, sender, err := hpke.NewSender(pk, kdf, aead, info(w.Purpose))
		if err != nil {
			fail("%s: %v", w.Name, err)
		}
		ct := must(sender.Seal(aad(header, w.Context), unhex(w.Key)))
		raw := append(append(header, enc...), ct...)
		if len(raw) != wrapLen {
			fail("%s: %d bytes", w.Name, len(raw))
		}
		text := "pq1." + base64.StdEncoding.EncodeToString(raw)
		if text == w.Wrap {
			fail("%s: the same as the vectors' wrap", w.Name)
		}
		// Go opens its own, under the same rules.
		key, err := open(text, readerFromSeed(unhex(seeds[w.Recipient])), w.Purpose, w.Context)
		if err != nil || !bytes.Equal(key, unhex(w.Key)) {
			fail("%s: Go doesn't open its own new wrap", w.Name)
		}
		out = append(out, freshWrap{w.Name, w.Purpose, w.Recipient, seeds[w.Recipient], publicKeys[w.Recipient], w.Context, w.Key, text})
	}
	data := must(json.MarshalIndent(map[string]any{
		"description": "New wraps made by Go's crypto/hpke (" + runtime.Version() + ") with its own random encapsulation, one of each of hybrid-wrap-v1.json's wraps, for the core's and the web clients' tests to open.",
		"wraps":       out,
	}, "", "  "))
	if err := os.WriteFile(outPath, append(data, '\n'), 0o644); err != nil {
		fail("%v", err)
	}
	return len(out)
}

type joinProofsFile struct {
	Version int `json:"version"`
	Inputs  struct {
		OrganizationID string `json:"organizationId"`
		JoinSecret     string `json:"joinSecret"`
		People         []struct {
			Name            string `json:"name"`
			UserID          string `json:"userId"`
			PublicKey       string `json:"publicKey"`
			PublicKeySha256 string `json:"publicKeySha256"`
		} `json:"people"`
	} `json:"inputs"`
	Proofs []struct {
		Name           string `json:"name"`
		OrganizationID string `json:"organizationId"`
		UserID         string `json:"userId"`
		PublicKey      string `json:"publicKey"`
		Proof          string `json:"proof"`
	} `json:"proofs"`
	Refusals []struct {
		Name           string `json:"name"`
		Proof          string `json:"proof"`
		OrganizationID string `json:"organizationId"`
		UserID         string `json:"userId"`
		PublicKey      string `json:"publicKey"`
		Why            string `json:"why"`
	} `json:"refusals"`
	ServerForms []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Valid bool   `json:"valid"`
	} `json:"serverForms"`
}

var proofRe = regexp.MustCompile(`^v2\.[A-Za-z0-9_-]{43}$`)

// A version 2 proof's MAC, if the proof has the form: `v2.` and 43 base64url
// characters of a 32-byte MAC.
func proofMAC(proof string) ([]byte, bool) {
	if !proofRe.MatchString(proof) {
		return nil, false
	}
	mac, err := base64.RawURLEncoding.Strict().DecodeString(proof[3:])
	if err != nil || len(mac) != 32 {
		return nil, false
	}
	return mac, true
}

// Join proofs, version 2: HMAC-SHA256(secret, "passbundle join v2", the
// organization id, the user id, SHA-256 of the hybrid public key), each
// joined with a zero byte.
func joinProof(secret []byte, org, user string, publicKey []byte) []byte {
	sum := sha256.Sum256(publicKey)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("passbundle join v2\x00" + org + "\x00" + user + "\x00"))
	m.Write(sum[:])
	return m.Sum(nil)
}

func checkJoinProofs(dir string, v vectorsFile) {
	var j joinProofsFile
	readJSON(filepath.Join(dir, "join-proofs-v2.json"), &j)
	if j.Version != 2 {
		fail("join proofs: version 2")
	}
	secret := must(base64.RawURLEncoding.Strict().DecodeString(j.Inputs.JoinSecret))
	keys := map[string][]byte{}
	for _, k := range v.Keys {
		keys[k.Name], _ = strictBase64(k.PublicKey)
	}
	for _, p := range j.Inputs.People {
		key := keys[p.Name]
		sum := sha256.Sum256(key)
		same("join proofs: "+p.Name+"'s key is hybrid-wrap-v1.json's", []byte(p.PublicKey), []byte(base64.StdEncoding.EncodeToString(key)))
		same("join proofs: "+p.Name+"'s key hash", sum[:], unhex(p.PublicKeySha256))
	}
	for _, p := range j.Proofs {
		mac, ok := proofMAC(p.Proof)
		if !ok {
			fail("join proofs: %s isn't in version 2's form", p.Name)
		}
		same("join proofs: "+p.Name, mac, joinProof(secret, p.OrganizationID, p.UserID, keys[p.PublicKey]))
	}
	for _, r := range j.Refusals {
		mac, ok := proofMAC(r.Proof)
		switch {
		case !ok && r.Why == "form":
		case ok && r.Why == "mismatch" && !hmac.Equal(mac, joinProof(secret, r.OrganizationID, r.UserID, keys[r.PublicKey])):
		default:
			fail("join proofs: %s isn't refused as %s", r.Name, r.Why)
		}
		checks++
	}
	for _, f := range j.ServerForms {
		_, ok := proofMAC(f.Value)
		if ok != f.Valid {
			fail("join proofs: server form %q: %v, not %v", f.Name, ok, f.Valid)
		}
		checks++
	}
}

// Open the agent's reply as the extension does, using the user id it sent.
// Check the messages with the recovered key, including their IVs and MACs.
func checkNativeMessaging(dir string) {
	var v struct {
		Seed  string
		Setup struct {
			Command, PublicKey, UserID string
			MessageID, Timestamp       int64
		}
		SharedSecret, SessionKey, Randomness string
		Messages                             []struct{ IV, Plaintext, EncString string }
	}
	readJSON(filepath.Join(dir, "native-messaging-v2.json"), &v)
	if v.Setup.Command != "setupEncryption" || v.Setup.UserID == "" || v.Setup.MessageID != 0 ||
		v.Setup.Timestamp != 1760000000000 || len(v.Messages) != 4 {
		fail("unexpected native messaging setup or messages")
	}
	var b3 b3File
	readJSON(filepath.Join(dir, "official", "concrete-hybrid-kems-04-b3.json"), &b3)
	part := b3.Vectors[2]
	seed := unhex(part.Seed)
	encoded := func(b []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(b)) }
	same("extension seed", encoded(seed), []byte(v.Seed))
	me := readerFromSeed(seed)
	same("extension public key", encoded(me.publicKey), []byte(v.Setup.PublicKey))
	key := must(open(v.SharedSecret, me, 5, []string{v.Setup.UserID}))
	same("agent session key", encoded(key), []byte(v.SessionKey))
	raw, _ := strictBase64(v.SharedSecret[4:])
	same("agent enc", raw[headerLen:headerLen+encLen], unhex(part.Ciphertext))
	randomness, ok := strictBase64(v.Randomness)
	if !ok {
		fail("the agent's randomness isn't base64")
	}
	same("agent randomness", randomness, unhex(part.Randomness))
	ss, enc := encapsDerand(me.publicKey[3:], randomness)
	same("agent enc from its randomness", enc, unhex(part.Ciphertext))
	same("agent shared secret from its randomness", ss, unhex(part.SharedSecret))
	// The reply opens for nothing else, each refused where opening refuses
	// it: another or no user, another purpose, another recipient, the old
	// RSA reply, a changed byte.
	changed := func(at int, b byte) string {
		r := append([]byte{}, raw...)
		r[at] = b
		return "pq1." + base64.StdEncoding.EncodeToString(r)
	}
	user := []string{v.Setup.UserID}
	for _, r := range []struct {
		name    string
		wrap    string
		reader  reader
		purpose int
		context []string
		at      string
	}{
		{"another user", v.SharedSecret, me, 5, []string{"another user"}, "open"},
		{"no user", v.SharedSecret, me, 5, []string{}, "open"},
		{"an empty user", v.SharedSecret, me, 5, []string{""}, "open"},
		{"the user and more", v.SharedSecret, me, 5, append(user, ""), "open"},
		{"another purpose", v.SharedSecret, me, 1, user, "purpose"},
		{"its purpose byte changed", changed(7, 1), me, 1, user, "open"},
		{"another recipient", v.SharedSecret, readerFromSeed(unhex(b3.Vectors[0].Seed)), 5, user, "recipient"},
		{"an RSA reply", base64.StdEncoding.EncodeToString(make([]byte, 256)), me, 5, user, "prefix"},
		{"a changed tag", changed(wrapLen-1, raw[wrapLen-1]^1), me, 5, user, "open"},
		{"a changed enc", changed(headerLen, raw[headerLen]^1), me, 5, user, "open"},
	} {
		_, err := open(r.wrap, r.reader, r.purpose, r.context)
		var why refused
		if !errors.As(err, &why) || why.at != r.at {
			fail("the agent's reply, %s: %v, not refused at %s", r.name, err, r.at)
		}
		checks++
	}
	b64 := base64.StdEncoding.EncodeToString
	flip := func(b []byte) []byte {
		c := append([]byte{}, b...)
		c[0] ^= 1
		return c
	}
	for _, m := range v.Messages {
		same("agent message", must(openType2(m.EncString, key)), []byte(m.Plaintext))
		iv, ct, mac, ok := type2Parts(m.EncString)
		if !ok {
			fail("an agent message isn't a type 2 string")
		}
		same("agent IV", encoded(iv), []byte(m.IV))
		// A change to its IV, ciphertext, or MAC is refused.
		for _, bad := range []string{
			"2." + b64(flip(iv)) + "|" + b64(ct) + "|" + b64(mac),
			"2." + b64(iv) + "|" + b64(flip(ct)) + "|" + b64(mac),
			"2." + b64(iv) + "|" + b64(ct) + "|" + b64(flip(mac)),
		} {
			if _, err := openType2(bad, key); err == nil {
				fail("a changed agent message opened")
			}
			checks++
		}
	}
	var request struct{ UserID string }
	if err := json.Unmarshal([]byte(v.Messages[0].Plaintext), &request); err != nil || request.UserID != v.Setup.UserID {
		fail("the first request must name the user who set up the channel")
	}
}
