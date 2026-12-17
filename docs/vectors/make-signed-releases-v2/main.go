// Makes docs/vectors/signed-releases-v2.json:
//
//	cd docs/vectors/make-signed-releases-v2 && go run . > ../signed-releases-v2.json
//
// Composite ML-DSA-87 and ECDSA P-384 signatures (RFC 10073,
// id-MLDSA87-ECDSA-P384-SHA512) on what PassBundle's software installs or
// takes: desktop releases, the desktop agent's releases, the command-line
// tool's releases, and the site rules feed, and a root's signature over a
// signing key with its start and end (DESIGN.md, "Quantum-safe encryption",
// "Signatures"). For each, a manifest signed with a fixed test key, and the
// changes every verifier must refuse: either half wrong or missing, another
// use's ctx, a changed manifest, and a signing key outside its dates.
//
// Go's own crypto/mldsa (FIPS 204's deterministic variant) and crypto/ecdsa
// (RFC 6979's nonces) sign, so the output is the same every run and Tier 1
// compares it with the file. check-signed-releases-v2.mjs checks every value
// again with Node's crypto (OpenSSL), and each verifier's tests (the core's
// and the agent's in passbundle-apps, the tool's and the extension's in
// passbundle-clients) read a copy.
//
// The composite signature, as RFC 10073 has it for this algorithm:
//
//	M'        = Prefix || Label || len(ctx) (1 byte) || ctx || SHA-512(M)
//	signature = ML-DSA-87.Sign(M', context = Label) || ECDSA-P384-SHA384.Sign(M') (DER)
//	publicKey = ML-DSA-87's public key (2,592 bytes) || the P-384 point, uncompressed (97 bytes)
//
// with M the manifest's exact bytes and ctx the use's string. A .csig file
// holds the signature's standard base64.
//
// TEST ONLY: every key here comes from fixed, published seeds. No build may
// trust one, except a test build of a verifier itself.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	// RFC 10073's Prefix, and its Label for id-MLDSA87-ECDSA-P384-SHA512.
	prefix = "CompositeAlgorithmSignatures2025"
	label  = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"

	mldsaPublicLen = 2592
	pointLen       = 97
	publicKeyLen   = mldsaPublicLen + pointLen
	mldsaSigLen    = 4627
	maxECDSALen    = 104
)

// Each use's ctx (DESIGN.md, "Signatures", "What's signed").
var uses = []struct{ name, ctx string }{
	{"desktop", "PassBundle desktop release v2"},
	{"agent", "PassBundle agent release v2"},
	{"cli", "PassBundle CLI release v2"},
	{"siteRules", "PassBundle site rules v2"},
	{"signingKey", "PassBundle signing key v1"},
}

func ctxOf(name string) string {
	for _, u := range uses {
		if u.name == name {
			return u.ctx
		}
	}
	fail("no use named %q", name)
	return ""
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "make-signed-releases-v2: "+format+"\n", args...)
	os.Exit(1)
}

func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func sha256Hex(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

// `count` bytes, counting up from `start`.
func counting(start byte, count int) []byte {
	b := make([]byte, count)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

type key struct {
	seed   []byte
	scalar []byte
	ml     *mldsa.PrivateKey
	ec     *ecdsa.PrivateKey
	public []byte
}

// A composite key from ML-DSA-87's 32-byte seed and P-384's 48-byte scalar.
func newKey(seed, scalar []byte) *key {
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	check(err)
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), scalar)
	check(err)
	point, err := ec.PublicKey.Bytes()
	check(err)
	public := join(ml.PublicKey().Bytes(), point)
	if len(public) != publicKeyLen {
		fail("a public key of %d bytes", len(public))
	}
	return &key{seed, scalar, ml, ec, public}
}

// RFC 10073's message representative.
func mPrime(ctx string, message []byte) []byte {
	if len(ctx) > 255 {
		fail("a ctx of %d bytes", len(ctx))
	}
	digest := sha512.Sum512(message)
	return join([]byte(prefix+label), []byte{byte(len(ctx))}, []byte(ctx), digest[:])
}

// ML-DSA-87's deterministic signature of message, with mldsaCtx as its context.
func mldsaHalf(k *key, message []byte, mldsaCtx string) []byte {
	sig, err := k.ml.SignDeterministic(message, &mldsa.Options{Context: mldsaCtx})
	check(err)
	return sig
}

// ECDSA P-384 with SHA-384 and RFC 6979's nonce (a nil random source), DER.
func ecdsaHalf(k *key, message []byte) []byte {
	digest := sha512.Sum384(message)
	sig, err := k.ec.Sign(nil, digest[:], crypto.SHA384)
	check(err)
	return sig
}

func compose(k *key, ctx string, message []byte) []byte {
	m := mPrime(ctx, message)
	return join(mldsaHalf(k, m, label), ecdsaHalf(k, m))
}

type ecdsaSig struct{ R, S *big.Int }

// The other valid ECDSA signature for the same (r, s): (r, n - s).
func otherS(der []byte) []byte {
	var rs ecdsaSig
	_, err := asn1.Unmarshal(der, &rs)
	check(err)
	rs.S = new(big.Int).Sub(elliptic.P384().Params().N, rs.S)
	out, err := asn1.Marshal(rs)
	check(err)
	return out
}

func flip(b []byte, at int) []byte {
	out := bytes.Clone(b)
	out[at] ^= 0x01
	return out
}

// What a verifier finds: whether the signature has the composite's form,
// and whether each half checks.
type result struct{ form, ml, ec bool }

const asciiSpace = " \t\n\f\r"

// The generator's own check, as the verifiers make it: strict base64 with
// white space around it, a public key of 2,689 bytes, an ML-DSA half of
// 4,627 bytes, an ECDSA half in DER with nothing after it, and each half
// over M'.
func verify(public []byte, ctx string, message []byte, file string) result {
	text := strings.Trim(file, asciiSpace)
	if strings.ContainsAny(text, "\r\n") {
		return result{}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(public) != publicKeyLen || len(raw) <= mldsaSigLen || len(raw) > mldsaSigLen+maxECDSALen {
		return result{}
	}
	mpk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), public[:mldsaPublicLen])
	if err != nil {
		return result{}
	}
	epk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), public[mldsaPublicLen:])
	if err != nil {
		return result{}
	}
	der := raw[mldsaSigLen:]
	var rs ecdsaSig
	rest, err := asn1.Unmarshal(der, &rs)
	if err != nil || len(rest) != 0 {
		return result{}
	}
	if again, err := asn1.Marshal(rs); err != nil || !bytes.Equal(again, der) {
		return result{}
	}
	m := mPrime(ctx, message)
	digest := sha512.Sum384(m)
	return result{
		form: true,
		ml:   mldsa.Verify(mpk, m, raw[:mldsaSigLen], &mldsa.Options{Context: label}) == nil,
		ec:   ecdsa.VerifyASN1(epk, digest[:], der),
	}
}

// Why a verifier refuses, or "" when it takes it.
func reason(r result) string {
	switch {
	case !r.form:
		return "form"
	case !r.ml && !r.ec:
		return "both"
	case !r.ml:
		return "mldsa"
	case !r.ec:
		return "ecdsa"
	}
	return ""
}

var dateForm = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// A time as a signing key's dates are written: RFC 3339, UTC, whole
// seconds, as 2026-12-06T00:00:00Z.
func parseDate(s string) (time.Time, bool) {
	if !dateForm.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.UTC().Format("2006-01-02T15:04:05Z") != s {
		return time.Time{}, false
	}
	return t, true
}

// What a root signs for a signing key: its public key, a zero byte, its
// start, a zero byte, and its end.
func certMessage(public []byte, start, end string) []byte {
	return join(public, []byte{0}, []byte(start), []byte{0}, []byte(end))
}

// Why a root's signature over a signing key isn't taken at `at`, or "": the
// signature first, then the dates' form, then whether `at` is within them
// (start and end included).
func certReason(root, public []byte, start, end, signature, at string) string {
	if why := reason(verify(root, ctxOf("signingKey"), certMessage(public, start, end), signature)); why != "" {
		return why
	}
	s, okStart := parseDate(start)
	e, okEnd := parseDate(end)
	if !okStart || !okEnd || s.After(e) {
		return "dates"
	}
	t, ok := parseDate(at)
	if !ok {
		fail("not a time: %q", at)
	}
	if t.Before(s) || t.After(e) {
		return "outside"
	}
	return ""
}

type Key struct {
	MLDSASeed    string `json:"mldsaSeed"`
	ECDSAPrivate string `json:"ecdsaPrivate"`
	PublicKey    string `json:"publicKey"`
}

type Keys struct {
	Test  Key `json:"test"`
	Root  Key `json:"root"`
	Other Key `json:"other"`
}

type Contexts struct {
	Desktop    string `json:"desktop"`
	Agent      string `json:"agent"`
	CLI        string `json:"cli"`
	SiteRules  string `json:"siteRules"`
	SigningKey string `json:"signingKey"`
}

type Reasons struct {
	Form    string `json:"form"`
	MLDSA   string `json:"mldsa"`
	ECDSA   string `json:"ecdsa"`
	Both    string `json:"both"`
	Dates   string `json:"dates"`
	Outside string `json:"outside"`
}

type RulesFile struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type Signed struct {
	Name      string     `json:"name"`
	Use       string     `json:"use"`
	Key       string     `json:"key"`
	Manifest  string     `json:"manifest"`
	Rules     *RulesFile `json:"rules,omitempty"`
	MPrime    string     `json:"mPrime"`
	Signature string     `json:"signature"`
}

type Refused struct {
	Name      string `json:"name"`
	Use       string `json:"use"`
	Key       string `json:"key"`
	Manifest  string `json:"manifest"`
	Signature string `json:"signature"`
	Why       string `json:"why"`
}

type Certificate struct {
	Name      string   `json:"name"`
	Root      string   `json:"root"`
	Key       string   `json:"key"`
	Start     string   `json:"start"`
	End       string   `json:"end"`
	Signed    string   `json:"signed"`
	Signature string   `json:"signature"`
	TakenAt   []string `json:"takenAt"`
	RefusedAt []string `json:"refusedAt"`
}

type RefusedCertificate struct {
	Name      string `json:"name"`
	Root      string `json:"root"`
	Key       string `json:"key"`
	Start     string `json:"start"`
	End       string `json:"end"`
	Signature string `json:"signature"`
	At        string `json:"at"`
	Why       string `json:"why"`
}

type Vectors struct {
	Version             int                  `json:"version"`
	TestOnly            string               `json:"testOnly"`
	Algorithm           string               `json:"algorithm"`
	Prefix              string               `json:"prefix"`
	Label               string               `json:"label"`
	Contexts            Contexts             `json:"contexts"`
	Reasons             Reasons              `json:"reasons"`
	Keys                Keys                 `json:"keys"`
	Signed              []Signed             `json:"signed"`
	Refused             []Refused            `json:"refused"`
	Certificates        []Certificate        `json:"certificates"`
	RefusedCertificates []RefusedCertificate `json:"refusedCertificates"`
}

func keyJSON(k *key) Key {
	return Key{hex.EncodeToString(k.seed), hex.EncodeToString(k.scalar), b64(k.public)}
}

const commit = "0123456789abcdef0123456789abcdef01234567"

func desktopFile(platform string, size int) string {
	ext := "tar.gz"
	if strings.HasPrefix(platform, "windows-") {
		ext = "zip"
	}
	return fmt.Sprintf(`{"name":"PassBundle-0.1.5-%s.%s","platform":"%s","size":%d,"sha256":"%s"}`,
		platform, ext, platform, size, sha256Hex("PassBundle 0.1.5 for "+platform))
}

// A desktop release's manifest, as the release workflows write it (jq's
// compact output, in this key order).
func desktopManifest(system, systemName string, files ...string) string {
	return fmt.Sprintf(`{"format":1,"app":"com.passbundle.app","tag":"%s-v0.1.5","version":"0.1.5","commit":"%s","notes":"What's new since 0.1.4:\n\n- Faster sync\n- Updates on %s","files":[%s]}`,
		system, commit, systemName, strings.Join(files, ","))
}

func cliFile(platform string, size int) string {
	ext := "tar.gz"
	if platform == "windows-x64" {
		ext = "zip"
	}
	return fmt.Sprintf(`{"name":"passbundle-0.1.5-%s.%s","platform":"%s","size":%d,"sha256":"%s"}`,
		platform, ext, platform, size, sha256Hex("passbundle 0.1.5 for "+platform))
}

// One manifest of a use, and a change to it for "changed after signing".
type manifest struct {
	use, name, text string
	rules           *RulesFile
	from, to        string
}

func main() {
	test := newKey(counting(0x40, 32), counting(0x80, 48))
	root := newKey(counting(0x10, 32), counting(0x50, 48))
	other := newKey(counting(0xb0, 32), counting(0xc0, 48))
	keys := map[string]*key{"test": test, "root": root, "other": other}

	rules := `{"schemaVersion":"1.0.0","hosts":{"login.example.test":{"forms":[{"category":"account-login","fields":{"username":["#member-number"],"password":["#secret"]},"passbundle":{"id":"login-member","verified":"2026-12-10"}}]}}}`
	rulesHash := sha256Hex(rules)

	manifests := []manifest{
		{
			use:  "desktop",
			name: "a Windows release",
			text: desktopManifest("windows", "Windows", desktopFile("windows-x64", 15728640)),
			from: `"size":15728640`, to: `"size":15728641`,
		},
		{
			use:  "desktop",
			name: "a Linux release",
			text: desktopManifest("linux", "Linux", desktopFile("linux-x64", 11534336), desktopFile("linux-arm64", 11010048)),
		},
		{
			use:  "agent",
			name: "a release for the agent's update task",
			text: fmt.Sprintf(`{"product":"passbundle-agent","version":"0.1.5","target":"windows-x86_64","url":"https://passbundle.com/agent/PassBundle-0.1.5-windows-x64.zip","size":15728640,"sha256":"%s"}`,
				sha256Hex("PassBundle 0.1.5 for windows-x64")),
			from: `"size":15728640`, to: `"size":15728641`,
		},
		{
			use:  "cli",
			name: "a command-line tool release",
			text: fmt.Sprintf(`{"format":1,"app":"com.passbundle.cli","tag":"cli-v0.1.5","version":"0.1.5","commit":"%s","notes":"What's new since 0.1.4:\n\n- Updates are checked with ML-DSA-87 and ECDSA P-384 together","files":[%s]}`,
				commit, strings.Join([]string{
					cliFile("macos-arm64", 31457280),
					cliFile("macos-x64", 32505856),
					cliFile("linux-x64", 33554432),
					cliFile("linux-arm64", 32505856),
					cliFile("windows-x64", 30408704),
				}, ",")),
			from: `"size":31457280`, to: `"size":31457281`,
		},
		{
			use:  "siteRules",
			name: "a site rules feed",
			text: fmt.Sprintf(`{"maps":{"forms":{"v1":{"filename":"forms-%s.json","cid":"%s","sha256":"%s"}}},"passbundle":{"sequence":43,"issued":"2026-12-14T00:00:00Z","expires":"2026-12-28T00:00:00Z"}}`,
				rulesHash[:16], rulesHash, rulesHash),
			rules: &RulesFile{fmt.Sprintf("forms-%s.json", rulesHash[:16]), rules},
			from:  `"sequence":43`, to: `"sequence":44`,
		},
	}

	v := Vectors{
		Version:   2,
		TestOnly:  "Every key here comes from fixed, published seeds, for tests only. No build may trust one, except a test build of a verifier itself.",
		Algorithm: "id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073): M' = prefix || label || len(ctx) || ctx || SHA-512(manifest); the signature is ML-DSA-87's over M' with the label as its context (4,627 bytes), then ECDSA P-384's over M' with SHA-384 (DER); the public key is ML-DSA-87's (2,592 bytes), then the P-384 point, uncompressed (97 bytes). A .csig file is the signature's standard base64, white space around it allowed.",
		Prefix:    prefix,
		Label:     label,
		Contexts:  Contexts{ctxOf("desktop"), ctxOf("agent"), ctxOf("cli"), ctxOf("siteRules"), ctxOf("signingKey")},
		Reasons: Reasons{
			Form:    "not a composite signature: not strict base64, not 4,627 bytes of ML-DSA then one DER ECDSA signature of at most 104 bytes with nothing after it",
			MLDSA:   "the ML-DSA half doesn't check (the ECDSA half does)",
			ECDSA:   "the ECDSA half doesn't check (the ML-DSA half does)",
			Both:    "neither half checks",
			Dates:   "signed, but its start or end isn't a time in the form 2026-12-06T00:00:00Z, or its start is after its end",
			Outside: "signed, but the time it's checked at is before its start or after its end",
		},
		Keys:                Keys{keyJSON(test), keyJSON(root), keyJSON(other)},
		Signed:              []Signed{},
		Refused:             []Refused{},
		Certificates:        []Certificate{},
		RefusedCertificates: []RefusedCertificate{},
	}

	sign := func(name string, m manifest, signature string) {
		if why := reason(verify(test.public, ctxOf(m.use), []byte(m.text), signature)); why != "" {
			fail("%s: refused (%s)", name, why)
		}
		v.Signed = append(v.Signed, Signed{name, m.use, "test", m.text, m.rules, hex.EncodeToString(mPrime(ctxOf(m.use), []byte(m.text))), signature})
	}
	refuse := func(name string, m manifest, keyName, text, signature, why string) {
		if got := reason(verify(keys[keyName].public, ctxOf(m.use), []byte(text), signature)); got != why {
			fail("%s: %q, not %q", name, got, why)
		}
		v.Refused = append(v.Refused, Refused{name, m.use, keyName, text, signature, why})
	}

	for _, m := range manifests {
		sign(m.name+", as signed", m, b64(compose(test, ctxOf(m.use), []byte(m.text))))
	}
	for _, m := range manifests {
		if m.from == "" {
			continue
		}
		ctx := ctxOf(m.use)
		message := []byte(m.text)
		mp := mPrime(ctx, message)
		good := compose(test, ctx, message)
		ml, ec := good[:mldsaSigLen], good[mldsaSigLen:]
		theirs := compose(other, ctx, message)

		sign(m.name+", its ECDSA half in its other valid form (n - s)", m, b64(join(ml, otherS(ec))))
		sign(m.name+", with a line end after it", m, b64(good)+"\n")

		refuse(m.name+", signed with another key", m, "test", m.text, b64(theirs), "both")
		changed := strings.Replace(m.text, m.from, m.to, 1)
		if changed == m.text {
			fail("%s: %q isn't in it", m.name, m.from)
		}
		refuse(m.name+", changed after signing", m, "test", changed, b64(good), "both")
		for _, u := range uses {
			if u.name != m.use {
				refuse(fmt.Sprintf("%s, signed for another use (%s)", m.name, u.ctx), m, "test", m.text, b64(compose(test, u.ctx, message)), "both")
			}
		}
		refuse(m.name+", signed with an empty ctx", m, "test", m.text, b64(compose(test, "", message)), "both")
		refuse(m.name+", its ML-DSA half from another key", m, "test", m.text, b64(join(theirs[:mldsaSigLen], ec)), "mldsa")
		refuse(m.name+", its ECDSA half from another key", m, "test", m.text, b64(join(ml, theirs[mldsaSigLen:])), "ecdsa")
		refuse(m.name+", its ML-DSA half with a bit changed", m, "test", m.text, b64(join(flip(ml, 2000), ec)), "mldsa")
		refuse(m.name+", its ECDSA half with a bit changed", m, "test", m.text, b64(join(ml, flip(ec, len(ec)-1))), "ecdsa")
		refuse(m.name+", its ML-DSA half made with the use's ctx in place of RFC 10073's label", m, "test", m.text, b64(join(mldsaHalf(test, mp, ctx), ec)), "mldsa")
		refuse(m.name+", only its ECDSA half", m, "test", m.text, b64(ec), "form")
		refuse(m.name+", only its ML-DSA half", m, "test", m.text, b64(ml), "form")
		refuse(m.name+", ML-DSA and ECDSA signatures of the manifest itself, not of M'", m, "test", m.text, b64(join(mldsaHalf(test, message, ctx), ecdsaHalf(test, message))), "both")
		refuse(m.name+", a byte after its ECDSA half", m, "test", m.text, b64(join(good, []byte{0})), "form")
		notBase64 := []byte(b64(good))
		notBase64[10] = '-'
		refuse(m.name+", not standard base64", m, "test", m.text, string(notBase64), "form")
	}

	// A root's signature over a signing key, with its start and end.
	signingCtx := ctxOf("signingKey")
	start, end := "2026-12-01T00:00:00Z", "2027-03-01T00:00:00Z"
	at := "2026-12-15T12:00:00Z"
	message := certMessage(test.public, start, end)
	good := compose(root, signingCtx, message)
	cert := Certificate{
		Name:      "the test key, certified by the root from December 1, 2026 to March 1, 2027",
		Root:      "root",
		Key:       "test",
		Start:     start,
		End:       end,
		Signed:    hex.EncodeToString(message),
		Signature: b64(good),
		TakenAt:   []string{start, at, end},
		RefusedAt: []string{"2026-11-30T23:59:59Z", "2027-03-01T00:00:01Z"},
	}
	for _, t := range cert.TakenAt {
		if why := certReason(root.public, test.public, start, end, cert.Signature, t); why != "" {
			fail("the certificate at %s: refused (%s)", t, why)
		}
	}
	for _, t := range cert.RefusedAt {
		if why := certReason(root.public, test.public, start, end, cert.Signature, t); why != "outside" {
			fail("the certificate at %s: %q, not outside", t, why)
		}
	}
	v.Certificates = append(v.Certificates, cert)

	refuseCert := func(name, keyName, s, e string, signature []byte, why string) {
		if got := certReason(root.public, keys[keyName].public, s, e, b64(signature), at); got != why {
			fail("%s: %q, not %q", name, got, why)
		}
		v.RefusedCertificates = append(v.RefusedCertificates, RefusedCertificate{name, "root", keyName, s, e, b64(signature), at, why})
	}
	signCert := func(s, e string) []byte { return compose(root, signingCtx, certMessage(test.public, s, e)) }
	ml, ec := good[:mldsaSigLen], good[mldsaSigLen:]
	refuseCert("signed by another key", "test", start, end, compose(other, signingCtx, message), "both")
	refuseCert("its end changed after signing", "test", start, "2027-12-01T00:00:00Z", good, "both")
	refuseCert("another key in the place of the one it certifies", "other", start, end, good, "both")
	refuseCert("signed for the site rules feed", "test", start, end, compose(root, ctxOf("siteRules"), message), "both")
	refuseCert("signed with an empty ctx", "test", start, end, compose(root, "", message), "both")
	refuseCert("its ML-DSA half with a bit changed", "test", start, end, join(flip(ml, 2000), ec), "mldsa")
	refuseCert("its ECDSA half with a bit changed", "test", start, end, join(ml, flip(ec, len(ec)-1)), "ecdsa")
	refuseCert("only its ML-DSA half", "test", start, end, ml, "form")
	refuseCert("its start after its end", "test", end, start, signCert(end, start), "dates")
	refuseCert("its start with fractions of a second", "test", "2026-12-01T00:00:00.000Z", end, signCert("2026-12-01T00:00:00.000Z", end), "dates")
	refuseCert("its end with an offset in place of Z", "test", start, "2027-03-01T00:00:00+00:00", signCert(start, "2027-03-01T00:00:00+00:00"), "dates")
	refuseCert("an end that isn't a day (February 30)", "test", start, "2027-02-30T00:00:00Z", signCert(start, "2027-02-30T00:00:00Z"), "dates")

	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	out.SetIndent("", "  ")
	check(out.Encode(v))
}
