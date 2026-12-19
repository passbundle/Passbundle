// What a fingerprint phrase looks like, as the web vault, the extension, the
// command-line tool, and our apps' core write it: words of EFF's long word
// list joined with hyphens (upstream's `hashPhrase`; the core's
// `fingerprint_phrase`). A sign-in request's key has five words; an
// account's or organization's hybrid key has eight (DESIGN.md, "Quantum-safe
// encryption", "What else names a key": about 103 bits, Q8). Four of the
// list's words have a hyphen of their own, so a phrase with one of them has
// more parts: about one five-word phrase in 390, such as
// "heritage-atom-kilometer-scandal-drop-down", which a check for five plain
// words refused. Both devices show the same phrase either way (DESIGN.md,
// "Approving a sign-in from another device", "The fingerprint phrase").
const word = "(?:drop-down|felt-tip|t-shirt|yo-yo|[a-z]+)";

/** A sign-in request's fingerprint phrase (five words), to find within a longer text. */
export const fingerprintPhraseSource = `${word}(?:-${word}){4}`;

/** A sign-in request's fingerprint phrase (five words), the whole text. */
export const fingerprintPhrase = new RegExp(`^${fingerprintPhraseSource}$`);

/** An account's or organization's fingerprint phrase over its hybrid key (eight words), the whole text. */
export const hybridFingerprintPhrase = new RegExp(`^${word}(?:-${word}){7}$`);
