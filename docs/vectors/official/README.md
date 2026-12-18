# Official test vectors

Copies of other people's published test vectors, which our implementations must pass (DESIGN.md, "Quantum-safe encryption", "Libraries"). Each file says where it's from and carries the notice its terms ask for. Only the values are copied: the hex the drafts wrap across lines is joined into one string, and nothing else is changed. They were read from the drafts' text at ietf.org and checked before copying: plain Node made each public key from its seed, decapsulated each ciphertext to its shared secret, and (A.6) ran HPKE's key schedule, every encryption, and every export, all equal to the drafts' values.

| File | From | Terms |
|---|---|---|
| `hpke-pq-05-a6.json` | `draft-ietf-hpke-pq-05` (July 6, 2026), Appendix A.6: MLKEM1024-P384, HKDF-SHA384, AES-256-GCM. https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt | An IETF Stream Internet-Draft under the IETF Trust's Legal Provisions (TLP 5.0, https://trustee.ietf.org/license-info). Section 3.c.iii lets anyone copy and distribute unmodified portions, attributed to the IETF and naming the document. Section 4 also licenses Code Components (its list includes "tables of values") under the Revised BSD License, with the notice in Section 6.d, which the file carries. |
| `concrete-hybrid-kems-04-b3.json` | `draft-irtf-cfrg-concrete-hybrid-kems-04` (July 6, 2026), Appendix B.3: MLKEM1024-P384. https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt | An IRTF Stream (CFRG) Internet-Draft. TLP 5.0 Section 8.g applies the Legal Provisions to the IRTF Stream, without Section 4 (so no BSD license for code), and Section 8.c.iii makes the license in Section 3.a (to copy, publish, display, and distribute in whole or in part, and to modify) not limited to the IETF Standards Process. The draft carries no notice limiting changes (Section 6.c). The file names the document and its authors. |

`hpke-pq-05` cites `concrete-hybrid-kems-03` and `hybrid-kems-12`; DESIGN.md names `concrete-hybrid-kems-04`. MLKEM1024-P384 is the same in both (the CG framework, SHAKE256, SHA3-256, and the label `MLKEM1024-P384`), and A.6's keys and shared secret come out of the same code as B.3's.

Who checks them:

- `check-hybrid/` (Go's standard library): every value in both files.
- The core (passbundle-apps, `core/src/hybrid/tests.rs`) and the web clients (passbundle-clients, `libs/key-management/src/keykeeper/hybrid/hybrid.spec.ts`): their copies of both, compared with these in Tier 1.
- `make-hybrid-wrap-v1.mjs` takes the KEM's part of each (seed, public key, ciphertext, shared secret) for `hybrid-wrap-v1.json`, and checks it with Node first.
