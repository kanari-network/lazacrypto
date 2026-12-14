import LazaCrypto.Curves

namespace LazaCrypto

/-- Policy for algorithm acceptance. Model only. -/
inductive CryptoPolicy where
  | classicalAllowed
  | hybridOrPqOnly
  | pqOnly
deriving DecidableEq, Repr

def CryptoPolicy.allowsCurve : CryptoPolicy -> CurveType -> Bool
  | .classicalAllowed, _ => true
  | .hybridOrPqOnly, c => c.isPostQuantum
  | .pqOnly, c => c.isPostQuantum && !c.isHybrid

def CryptoPolicy.requiresQuantumResistance : CryptoPolicy -> Bool
  | .classicalAllowed => false
  | .hybridOrPqOnly => true
  | .pqOnly => true

theorem pqOnly_implies_post_quantum (p : CryptoPolicy) (c : CurveType) :
    p = .pqOnly -> p.allowsCurve c = true -> c.isPostQuantum = true := by
  intro hp hallow
  subst hp
  simp [CryptoPolicy.allowsCurve] at hallow
  exact hallow.1

theorem pqOnly_rejects_hybrid (p : CryptoPolicy) (c : CurveType) :
    p = .pqOnly -> c.isHybrid = true -> p.allowsCurve c = false := by
  intro hp hhy
  subst hp
  simp [CryptoPolicy.allowsCurve, hhy]

theorem pqOnly_rejects_classical (c : CurveType) :
    CryptoPolicy.pqOnly.allowsCurve c = true -> c.isClassical = false := by
  intro h
  have hpq : c.isPostQuantum = true := by
    simp [CryptoPolicy.allowsCurve] at h
    exact h.1
  exact post_quantum_not_classical c hpq

theorem hybridOrPqOnly_rejects_classical (c : CurveType) :
    CryptoPolicy.hybridOrPqOnly.allowsCurve c = true -> c.isClassical = false := by
  intro h
  simp [CryptoPolicy.allowsCurve] at h
  exact post_quantum_not_classical c h

theorem hybridOrPqOnly_allows_hybrid (c : CurveType) :
    c.isHybrid = true -> CryptoPolicy.hybridOrPqOnly.allowsCurve c = true := by
  intro h
  simp [CryptoPolicy.allowsCurve, hybrid_implies_post_quantum c h]

theorem pqOnly_allows_pure_pq (c : CurveType) :
    c.isPostQuantum = true -> c.isHybrid = false -> CryptoPolicy.pqOnly.allowsCurve c = true := by
  intro hpq hhy
  simp [CryptoPolicy.allowsCurve, hpq, hhy]

theorem classicalAllowed_allows_all (c : CurveType) :
    CryptoPolicy.classicalAllowed.allowsCurve c = true := by
  rfl

theorem quantum_resistant_policy_rejects_k256 :
    CryptoPolicy.hybridOrPqOnly.allowsCurve .K256 = false := by rfl

theorem quantum_resistant_policy_rejects_p256 :
    CryptoPolicy.hybridOrPqOnly.allowsCurve .P256 = false := by rfl

theorem quantum_resistant_policy_rejects_ed25519 :
    CryptoPolicy.hybridOrPqOnly.allowsCurve .Ed25519 = false := by rfl

theorem pqOnly_accepts_dilithium3 :
    CryptoPolicy.pqOnly.allowsCurve .Dilithium3 = true := by rfl

theorem pqOnly_accepts_sphincs :
    CryptoPolicy.pqOnly.allowsCurve .SphincsPlusSha256Robust = true := by rfl

theorem pqOnly_rejects_ed25519_dilithium3_hybrid :
    CryptoPolicy.pqOnly.allowsCurve .Ed25519Dilithium3 = false := by rfl

theorem pqOnly_subset_hybridOrPqOnly (c : CurveType) :
    CryptoPolicy.pqOnly.allowsCurve c = true ->
    CryptoPolicy.hybridOrPqOnly.allowsCurve c = true := by
  intro h
  simp [CryptoPolicy.allowsCurve] at h ⊢
  exact h.1

theorem quantum_resistant_policy_implies_post_quantum (p : CryptoPolicy) (c : CurveType) :
    p.requiresQuantumResistance = true -> p.allowsCurve c = true -> c.isPostQuantum = true := by
  intro hr hallow
  cases p
  · simp [CryptoPolicy.requiresQuantumResistance] at hr
  · simpa [CryptoPolicy.allowsCurve] using hallow
  · simp [CryptoPolicy.allowsCurve] at hallow
    exact hallow.1

theorem pqOnly_allows_iff (c : CurveType) :
    CryptoPolicy.pqOnly.allowsCurve c = true ↔
    c.isPostQuantum = true ∧ c.isHybrid = false := by
  cases c <;> simp [CryptoPolicy.allowsCurve, CurveType.isPostQuantum, CurveType.isHybrid]

theorem hybridOrPqOnly_subset_classicalAllowed (c : CurveType) :
    CryptoPolicy.hybridOrPqOnly.allowsCurve c = true ->
    CryptoPolicy.classicalAllowed.allowsCurve c = true := by
  intro _
  rfl

/-- Permissiveness order on policies: `p` permits no more than `q`. -/
def CryptoPolicy.PermitsLE (p q : CryptoPolicy) : Prop :=
  ∀ c : CurveType, p.allowsCurve c = true -> q.allowsCurve c = true

theorem permitsLE_refl (p : CryptoPolicy) : p.PermitsLE p :=
  fun _ h => h

theorem permitsLE_trans {p q r : CryptoPolicy} :
    p.PermitsLE q -> q.PermitsLE r -> p.PermitsLE r :=
  fun hpq hqr _ h => hqr _ (hpq _ h)

theorem pqOnly_le_hybridOrPqOnly : CryptoPolicy.pqOnly.PermitsLE .hybridOrPqOnly :=
  fun c h => pqOnly_subset_hybridOrPqOnly c h

theorem hybridOrPqOnly_le_classicalAllowed :
    CryptoPolicy.hybridOrPqOnly.PermitsLE .classicalAllowed :=
  fun c h => hybridOrPqOnly_subset_classicalAllowed c h

theorem quantum_resistant_le_of_permits {p q : CryptoPolicy} :
    p.PermitsLE q -> q.requiresQuantumResistance = true ->
    p.requiresQuantumResistance = true := by
  intro hpq hq
  cases p <;> cases q
  · simp [CryptoPolicy.requiresQuantumResistance] at hq
  · exfalso
    have hK := hpq .K256
    simp [CryptoPolicy.allowsCurve, CurveType.isPostQuantum] at hK
  · exfalso
    have hK := hpq .K256
    simp [CryptoPolicy.allowsCurve, CurveType.isPostQuantum] at hK
  · simp [CryptoPolicy.requiresQuantumResistance] at hq
  · rfl
  · rfl
  · simp [CryptoPolicy.requiresQuantumResistance] at hq
  · rfl
  · rfl

end LazaCrypto