# CF-KYA: adaptive cryptographic composition

**Research essay and reproducible engineering pilot | MIT | 2026-12-24**

## Abstract

An autonomous agent should not choose its own cipher merely because it is inexpensive, available or confidently recommended. A cryptographic system should change its operational configuration when the assumptions that justify it change, without silently weakening the guarantees its owner requires.

We propose an adaptive cryptographic composition rule: represent uncertainty about cryptographic assumptions as a family of possible compromise worlds; admit only standardized constructions that meet the owner's requirements in every declared world; select the least-cost admissible construction; and invalidate the prior transport generation when that family changes. CF-KYA can supply an additional evidence veto, but cannot create cryptographic authority.

This is a candidate *cipher architecture*, not a new block cipher, KEM, secret combiner or security reduction. The contribution is a particular policy and transport integration, with a conditional mathematical proof and a working implementation. Its originality relative to all prior art has not been established.

## 1. What AI's mathematical advances actually give us

The [August 1 OpenAI report](https://openai.com/index/ten-advances-in-mathematics/) and [Chapter 7 of the collected proofs](https://cdn.openai.com/pdf/ten-proofs-oai.pdf) describe a hardness result for approximating the **worst-case Euclidean closest vector problem (CVP)** within a factor of n^(1/400), through a reduction from 3SAT. Informally, the reduction establishes that an algorithm solving the stated approximation problem on every input efficiently could solve the corresponding hard decision problem efficiently.

This matters to cryptography because lattice geometry is one of its mathematical foundations. But worst-case hardness of that particular CVP approximation problem does not establish average-case Module Learning with Errors hardness, the concrete security of ML-KEM, or the security of an arbitrary combination of ciphers. Parameters, distributions, reductions and attacker models matter. In particular, an NP-hard problem is not automatically a secure cipher; a cryptosystem's keys and ciphertexts occupy a particular distribution of inputs.

The [October 26 OpenAI account](https://openai.com/index/building-scientific-understanding-with-academic-communities/) describes an AI-assisted refutation of an ETH-related mathematical conjecture, verified in Lean. This is a second lesson: machine-generated mathematics can change which assumptions researchers consider defensible. It is not evidence that ML-KEM or X25519 has been broken.

The engineering consequence is not to invent a new encryption function from either result. It is to make the choice of protection explicit, revisable and independent of the agent's confidence. A new mathematical result must be translated into a specific failed assumption by a competent, authorized reviewer before the system changes its policy.

## 2. Mathematical model

Let F = {X, M, C, A, P} denote failures of the required guarantees of X25519, ML-KEM, conventional certificate authentication, authenticated encryption (AEAD), and the trusted platform respectively. A world w is a subset of F. Membership means the associated guarantee cannot be relied upon. There are 2^5 = 32 worlds.

The owner declares a nonempty family W of possible worlds. No probability distribution or independence assumption is required. Let good(f,w) mean f is not in w. For classical exchange x and hybrid exchange h, define

    E_x(w) = good(X,w)
    E_h(w) = good(X,w) OR good(M,w)

    Conf(g,w) = good(P,w) AND good(A,w) AND E_g(w)
    Auth(g,w) = good(P,w) AND good(C,w)

These are stipulated assurance predicates, not cryptographic security proofs. The hybrid disjunction is conditional upon the exact standardized construction satisfying the required hybrid security property, including its combiner, transcript binding, key derivation, negotiation, randomness and implementation assumptions. It is not a claim that arbitrarily concatenating or XORing two secrets preserves IND-CCA security.

The difference between W = {{X},{M}} and W = {{X,M}} is essential. In the first family, each contemplated world retains one component; in the second, no component survives in the contemplated world. A hybrid does not repair a common-mode platform, AEAD or certificate failure. Conventional RSA server authentication is deliberately modeled separately: neither group supplies post-quantum certificate authentication.

Let O, L and R be the owner's allowed groups, locally supported groups, and independently provisioned peer capabilities. Define

    D = O intersect L intersect R
    S(W) = {g in D : for every w in W, Conf(g,w) AND Auth(g,w)}

The resolver fails closed if S(W) is empty. Otherwise it returns the unique lexicographic minimum of (cost(g), order(g)) over S(W). Costs 1 and 2 in this prototype are illustrative preferences, not measurements of computational cost.

## 3. Conditional no-downgrade theorem

**Theorem.** Fix D, the predicates, the costs and total ordering. For nonempty W contained in W', S(W') is contained in S(W). The resolver returns the least admissible element if one exists. If the old winner belongs to S(W'), it remains the winner.

**Proof.** Take arbitrary g in S(W'). By definition, g belongs to D and both assurance predicates hold for every w in W'. Because W is contained in W', they hold for every w in W. Thus g belongs to S(W); inclusion follows. The finite filter evaluates exactly that conjunction, and ordering makes its minimum unique. If the earlier minimum survives, every candidate in the new set was already a candidate in the old set and cannot rank ahead of that minimum. If no candidate remains, the algorithm rejects. QED.

This is a proof of policy monotonicity, not of computational indistinguishability, confidentiality against a particular real adversary, or the security of TLS itself. It does not apply if D, ordering or predicates change. It also does not prove that an owner has correctly identified every relevant compromise world.

**Corollary.** An independent advisory veto Q can only remove permission to proceed. For a fixed W, the returned selection is either the minimum of S(W) or rejection. An advisory cannot add a candidate to S(W), waive failed assumptions or supply authorization.

Concrete counterexamples illustrate why this matters. With W={{X}}, classical exchange is inadmissible but hybrid is conditionally admissible. A failed hybrid handshake does not authorize a classical retry. With W={{C}}, the system rejects both, regardless of the size of their keys. With W={{X,M}}, both exchange predicates fail. These are distinct from selecting the strongest-sounding algorithm.

## 4. From mathematical rule to working transport

The pilot configures the existing Node/OpenSSL TLS 1.3 implementation to accept exactly the selected group, X25519 or X25519MLKEM768, with TLS_AES_256_GCM_SHA384. It uses fresh connections and rejects session reuse. It wraps the existing Agent Work MCP verifier, which evaluates a signed synthetic work bundle against an independently configured trusted anchor.

The owner capability is created inside a trusted process, not from an HTTP request. Its compromise-world family is immutable at each generation. An update must increase the generation and retain every previously declared world; removing worlds requires a separately trusted new epoch. An update also destroys sockets associated with the old gate. The gate checks generation and the optional synchronous, trusted owner advisory before dispatch, after the awaited verifier response and while streaming. This cannot revoke bytes already delivered or undo work that was already dispatched. It is not a distributed key-revocation or persistent rollback-safe protocol.

The actual public CF-KYA core is tested with synthetic supporting and contradictory evidence. Its result is an advisory with authorized=false and basis=caller_declarations_only; a HOLD vetoes, and require_critical_claim must be false for the no-declared-gap case. It never certifies the truth of a declaration or grants the caller authority. The test imports the pinned published core by verified hash, not an imitation of its interface.

Peer and local capability sets are operator inputs, not claims from arbitrary callers. This test has conventional server authentication only; it does not authenticate clients, authenticate a remote agent's human principal, recover keys after compromise, attest endpoints, establish buyer authorization or settle payments.

## 5. Results: actual tests, not simulated encryption

The initial draft exposed two guard defects under independent review: sparse/accessor arrays were not handled safely, and the evidence-veto interface was absent. Negative regression tests reproduced these issues before correction. The revised implementation was tested on Windows with Node 24.24.0 and OpenSSL 3.5.10; disposable localhost certificates were generated using the installed Git OpenSSL executable.

Final run: **6/6 tests passed; zero failures; zero skips** (25.14 seconds). The suite covers:

- Exact selection, group intersection, stale generations, world rollback, unsupported assumptions and untrusted owner objects.
- All 32 individual worlds, both group predicates, and all 1,024 ordered pairs of single-world extensions. This is not enumeration of all 2^32 families.
- Actual hybrid-only TLS 1.3 HTTPS negotiation and MCP initialization, discovery and verification of the genuine portable-work audit fixture; tampered signature rejected and intact bundle verified.
- A classical-only client, an untrusted certificate, invalid host/origin/path/method/content-type, and a body beyond 1 MiB are rejected without MCP dispatch. An over-limit request can terminate by connection reset.
- Evidence HOLD before dispatch, and a policy-generation change during processing that prevents the old gate from returning the response or admitting a subsequent request.
- Malformed array and advisory inputs, including deceptive iteration and indexed getters; real pinned CF-KYA core outputs supporting a synthetic claim versus contradicting it.

The implementation was generated and independently reviewed through the PC's authenticated GPT-6.3 Astra session. Reproduce beside the existing Agent Work MCP experiment with its locked dependencies installed:

    node --test adaptive-crypto.test.mjs

To run all six tests without skips, set TEST_OPENSSL to a trusted absolute OpenSSL executable path; set TEST_CFKYA_CORE_PATH to the byte-identical public [CF-KYA core](https://github.com/LunaTIKTOK/petit-lapin-mcp/blob/392bb5482642dd10bc0b41ff9739dcd35a752479/src/petit_lapin_mcp/core.py) and TEST_CFKYA_PYTHON to a trusted absolute Python executable with Pydantic available. The expected SHA-256 of the core is 36672a5881f77af0dcb90d817a404b307d84b6a8554f05b9ede6598bd64a4e49. The tests generate synthetic local certificates and use loopback only. No live funds, external customer data, API secrets or production integration are involved.

## 6. Toward a genuinely dynamic cipher

The next research problem is a composable, authenticated transition between encryption epochs: preserve both the security of the work object and its relationship to the owner, while permitting independently verified policy changes. A credible next theorem must define the attacker, exposure schedule, permitted transitions, key erasure and recovery conditions, and target security game. In particular, post-compromise security requires fresh entropy inaccessible to the attacker; rotating labels or re-encrypting with a compromised secret is insufficient.

Useful prior art includes [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), [NIST SP 800-227](https://doi.org/10.6028/NIST.SP.800-227), [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html) and [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), and [Giacon, Heuer and Poettering's robust KEM combiners](https://eprint.iacr.org/2018/024). The latter explains why composition itself needs a precise security argument and binding of component encapsulations. [Updatable Encryption with Post-Compromise Security](https://eprint.iacr.org/2018/118) offers a separate research direction for ciphertext evolution. Consensus finality can coordinate which epoch is current, but is not encryption.

A subsequent version should formalize the state-transition theorem in a proof assistant, independently reproduce it, test authenticated persistent epochs across crashes and competing agents, and compare the construction against conventional fixed hybrid TLS. A cryptographic reduction would require substantially more research and independent cryptographer review. The current pilot supplies neither that reduction nor a protocol suitable for production deployment.

The principle is simple: mathematical uncertainty should change the permissible actions of an agent, not be concealed behind its confidence. The gate is a first working experiment in enforcing that principle.

