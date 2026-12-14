import LazaCrypto.Dispatch

namespace LazaCrypto

/-- Abstract primitive correctness assumptions (not proved here). -/
structure PrimitiveAssumptions where
  classicalSigCorrect : Prop
  pqSigCorrect : Prop
  hybridSigCorrect : Prop
  kemCorrect : Prop
  zkLoginProofCorrect : Prop

/-- Protocol-level acceptance model: route selected and required primitive assumption holds. -/
def acceptedByRoute (a : PrimitiveAssumptions) : VerifyRoute -> Prop
  | .classicalEcdsaOrEd25519 => a.classicalSigCorrect
  | .hybrid => a.hybridSigCorrect
  | .purePqc => a.pqSigCorrect
  | .kemEncapsulationOnly => a.kemCorrect
  | .zkLoginBundle => a.zkLoginProofCorrect

def curveAccepted (a : PrimitiveAssumptions) (policy : CryptoPolicy) (c : CurveType) : Prop :=
  policy.allowsCurve c = true ∧ acceptedByRoute a c.verifyRoute

theorem pq_policy_needs_no_classical_primitive
    (a : PrimitiveAssumptions) (c : CurveType)
    (h : curveAccepted a .hybridOrPqOnly c) :
    c.isClassical = false := by
  rcases h with ⟨hallow, _⟩
  exact hybridOrPqOnly_rejects_classical c hallow

theorem pqOnly_no_hybrid_route
    (a : PrimitiveAssumptions) (c : CurveType)
    (h : curveAccepted a .pqOnly c) :
    c.isHybrid = false := by
  rcases h with ⟨hallow, _⟩
  simp [CryptoPolicy.allowsCurve] at hallow
  cases hhy : c.isHybrid <;> simp [hhy] at hallow ⊢

theorem pqOnly_accepted_route_pq_or_kem
    (a : PrimitiveAssumptions) (c : CurveType)
    (h : curveAccepted a .pqOnly c) :
    c.verifyRoute = .purePqc ∨ c.verifyRoute = .kemEncapsulationOnly := by
  rcases h with ⟨hallow, _⟩
  cases c <;> simp [CryptoPolicy.allowsCurve, CurveType.verifyRoute, CurveType.isPostQuantum, CurveType.isHybrid] at hallow ⊢

/-- Soundness projection: acceptance always implies the policy allows the curve. -/
theorem curveAccepted_implies_allowed
    (a : PrimitiveAssumptions) (p : CryptoPolicy) (c : CurveType)
    (h : curveAccepted a p c) :
    p.allowsCurve c = true :=
  h.1

/-- Soundness projection: acceptance always implies the route's primitive assumption. -/
theorem curveAccepted_implies_primitive
    (a : PrimitiveAssumptions) (p : CryptoPolicy) (c : CurveType)
    (h : curveAccepted a p c) :
    acceptedByRoute a c.verifyRoute :=
  h.2

/-- Composition: under `pqOnly`, acceptance pins down which primitive
assumption must hold, by route. -/
theorem pqOnly_accepted_primitive
    (a : PrimitiveAssumptions) (c : CurveType)
    (h : curveAccepted a .pqOnly c) :
    (c.verifyRoute = .purePqc -> a.pqSigCorrect) ∧
    (c.verifyRoute = .kemEncapsulationOnly -> a.kemCorrect) := by
  obtain ⟨hallow, hacc⟩ := h
  constructor
  · intro hrp
    rw [hrp] at hacc
    exact hacc
  · intro hrk
    rw [hrk] at hacc
    exact hacc

end LazaCrypto