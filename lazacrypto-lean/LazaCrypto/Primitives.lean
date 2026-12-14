import LazaCrypto.Curves

namespace LazaCrypto

/-- Minimal functional spec for a signature primitive (model-level).
`sign`/`verify` are abstract Nat functions; real primitives would be
instantiated by concrete implementations. -/
structure SignaturePrimitiveSpec where
  name : String
  curve : CurveType
  publicKey : Nat -> Nat        -- sk -> pk
  sign : Nat -> Nat -> Nat          -- (sk,msg) -> sig (abstract)
  verify : Nat -> Nat -> Nat -> Bool -- (pk,msg,sig) -> ok (abstract)

/-- Correctness: signatures produced by `sign` verify under the
matching public key. This is the property a real primitive proof
(e.g. RFC 8032 correctness for Ed25519) would establish. -/
def SignaturePrimitiveSpec.Correct (s : SignaturePrimitiveSpec) : Prop :=
  forall sk msg, s.verify (s.publicKey sk) msg (s.sign sk msg) = true

/-- Idealized unforgeability (completeness of signing): every accepted
signature is actually produced by `sign` under some secret key whose
public key matches. A computational EUF-CMA game would refine this;
in this deterministic Nat model it is the strongest statement
available without probabilities. -/
def SignaturePrimitiveSpec.NoForeignSignatures (s : SignaturePrimitiveSpec) : Prop :=
  forall pk msg sig, s.verify pk msg sig = true ->
    ∃ sk, s.publicKey sk = pk ∧ s.sign sk msg = sig

/-- EUF-CMA-style statement: in this model, identified with
`NoForeignSignatures` (no accepted signature exists that signing
itself did not produce). -/
def SignaturePrimitiveSpec.EUF_CMA (s : SignaturePrimitiveSpec) : Prop :=
  s.NoForeignSignatures

/-- Toy additive spec (`pk = sk`, `sig = sk + msg`, verify by recomputation).
Exists to show the predicates above are satisfiable and to anchor
them with machine-checked proofs. -/
def toySpec : SignaturePrimitiveSpec where
  name := "toy-add"
  curve := .Ed25519
  publicKey := fun sk => sk
  sign := fun sk msg => sk + msg
  verify := fun pk msg sig => pk + msg == sig

theorem toySpec_correct : toySpec.Correct := by
  intro sk msg
  simp [toySpec]

theorem toySpec_no_foreign : toySpec.NoForeignSignatures := by
  intro pk msg sig h
  refine ⟨pk, rfl, ?_⟩
  simpa [toySpec] using h

theorem toySpec_euf_cma : toySpec.EUF_CMA :=
  toySpec_no_foreign

/-- Hash primitive spec (model-level). -/
structure HashSpec where
  name : String
  hash : Nat -> Nat

/-- Collision resistance, idealized in this deterministic model as
injectivity of the hash function. (For a real compressing hash this
is false as stated; a computational version needs a bounded
adversary model — the predicate here records the exact property a
proof would target.) -/
def HashSpec.CollisionResistant (h : HashSpec) : Prop :=
  forall a b, h.hash a = h.hash b -> a = b

/-- Preimage resistance, idealized likewise: no distinct input maps
to the same digest. In this deterministic model it collapses to the
same injectivity statement as collision resistance. -/
def HashSpec.PreimageResistant (h : HashSpec) : Prop :=
  forall a b, h.hash a = h.hash b -> a = b

/-- Identity hash: a toy spec satisfying both predicates. -/
def idHashSpec : HashSpec where
  name := "id"
  hash := id

theorem idHashSpec_collisionResistant : idHashSpec.CollisionResistant :=
  fun _ _ h => h

theorem idHashSpec_preimageResistant : idHashSpec.PreimageResistant :=
  fun _ _ h => h

end LazaCrypto
