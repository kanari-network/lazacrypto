import LazaCrypto.Curves
import LazaCrypto.Policy

namespace LazaCrypto

/-- Which verification route is used by the Rust dispatcher model. -/
inductive VerifyRoute where
  | classicalEcdsaOrEd25519
  | hybrid
  | purePqc
  | kemEncapsulationOnly
  | zkLoginBundle
deriving DecidableEq, Repr

def CurveType.verifyRoute : CurveType -> VerifyRoute
  | .K256 | .P256 | .P384 | .P521 | .Ed25519 => .classicalEcdsaOrEd25519
  | .K256Dilithium3 | .Ed25519Dilithium3 => .hybrid
  | .Dilithium2 | .Dilithium3 | .Dilithium5 | .SphincsPlusSha256Robust | .Falcon512 | .Falcon1024 => .purePqc
  | .MlKem512 | .MlKem768 | .MlKem1024 => .kemEncapsulationOnly
  | .ZkLogin => .zkLoginBundle

inductive SignRoute where
  | normalKey
  | rejectedNoSigningKey
  | rejectedKemKey
deriving DecidableEq, Repr

def CurveType.signRoute : CurveType -> SignRoute
  | .ZkLogin => .rejectedNoSigningKey
  | .MlKem512 | .MlKem768 | .MlKem1024 => .rejectedKemKey
  | _ => .normalKey

def verificationRequiresTaggedAddress : Bool := true

/-- Policy gate before accepting a curve for verification/signing selection. -/
def allowedByQuantumPolicy (policy : CryptoPolicy) (c : CurveType) : Bool :=
  policy.allowsCurve c

theorem zklogin_verify_route : CurveType.ZkLogin.verifyRoute = .zkLoginBundle := by rfl
theorem zklogin_sign_rejected : CurveType.ZkLogin.signRoute = .rejectedNoSigningKey := by rfl

theorem hybrid_route_is_hybrid (c : CurveType) :
    c.verifyRoute = .hybrid -> c.isHybrid = true := by
  cases c <;> simp [CurveType.verifyRoute, CurveType.isHybrid]

theorem pure_pqc_route_implies_post_quantum (c : CurveType) :
    c.verifyRoute = .purePqc -> c.isPostQuantum = true := by
  cases c <;> simp [CurveType.verifyRoute, CurveType.isPostQuantum]

theorem classical_route_implies_classical (c : CurveType) :
    c.verifyRoute = .classicalEcdsaOrEd25519 -> c.isClassical = true := by
  cases c <;> simp [CurveType.verifyRoute, CurveType.isClassical]

theorem quantum_policy_blocks_classical_route (c : CurveType) :
    CryptoPolicy.hybridOrPqOnly.allowsCurve c = true -> c.verifyRoute ≠ .classicalEcdsaOrEd25519 := by
  cases c <;> simp [CryptoPolicy.allowsCurve, CurveType.verifyRoute, CurveType.isPostQuantum]

theorem pqOnly_blocks_hybrid_route (c : CurveType) :
    CryptoPolicy.pqOnly.allowsCurve c = true -> c.verifyRoute ≠ .hybrid := by
  cases c <;> simp [CryptoPolicy.allowsCurve, CurveType.verifyRoute, CurveType.isPostQuantum, CurveType.isHybrid]

theorem sign_route_rejected_iff_zklogin (c : CurveType) :
    c.signRoute = .rejectedNoSigningKey ↔ c = .ZkLogin := by
  cases c <;> simp [CurveType.signRoute]

theorem non_zklogin_non_mlkem_sign_route_normal (c : CurveType) (h : c ≠ .ZkLogin)
    (h2 : c.isMlKem = false) :
    c.signRoute = .normalKey := by
  cases c <;> simp_all [CurveType.signRoute, CurveType.isMlKem]

theorem sign_route_normal_iff_signable (c : CurveType) :
    c.signRoute = .normalKey ↔ c.supportsDirectMessageSigning = true := by
  cases c <;> simp [CurveType.signRoute, CurveType.supportsDirectMessageSigning]

theorem mlkem_verify_route_kem (c : CurveType) :
    c.isMlKem = true -> c.verifyRoute = .kemEncapsulationOnly := by
  cases c <;> simp [CurveType.isMlKem, CurveType.verifyRoute]

theorem mlkem_sign_route_rejected_kem (c : CurveType) :
    c.isMlKem = true -> c.signRoute = .rejectedKemKey := by
  cases c <;> simp [CurveType.isMlKem, CurveType.signRoute]

theorem pqOnly_route_ne_classical_hybrid_zklogin (c : CurveType) :
    CryptoPolicy.pqOnly.allowsCurve c = true ->
    c.verifyRoute ≠ .classicalEcdsaOrEd25519 ∧
    c.verifyRoute ≠ .hybrid ∧
    c.verifyRoute ≠ .zkLoginBundle := by
  intro h
  cases c <;>
    simp_all [CryptoPolicy.allowsCurve, CurveType.verifyRoute, CurveType.isPostQuantum,
      CurveType.isHybrid]

theorem verify_route_cases (c : CurveType) :
    c.verifyRoute = .classicalEcdsaOrEd25519 ∨ c.verifyRoute = .hybrid ∨
    c.verifyRoute = .purePqc ∨ c.verifyRoute = .kemEncapsulationOnly ∨
    c.verifyRoute = .zkLoginBundle := by
  cases c <;> simp [CurveType.verifyRoute]

theorem hybrid_route_iff (c : CurveType) :
    c.verifyRoute = .hybrid ↔ c.isHybrid = true := by
  cases c <;> simp [CurveType.verifyRoute, CurveType.isHybrid]

theorem classical_route_iff (c : CurveType) :
    c.verifyRoute = .classicalEcdsaOrEd25519 ↔ c.isClassical = true := by
  cases c <;> simp [CurveType.verifyRoute, CurveType.isClassical]

theorem pure_pqc_route_iff (c : CurveType) :
    c.verifyRoute = .purePqc ↔
    c.isPostQuantum = true ∧ c.isHybrid = false ∧ c.isMlKem = false := by
  cases c <;>
    simp [CurveType.verifyRoute, CurveType.isPostQuantum, CurveType.isHybrid, CurveType.isMlKem]

theorem kem_route_iff (c : CurveType) :
    c.verifyRoute = .kemEncapsulationOnly ↔ c.isMlKem = true := by
  cases c <;> simp [CurveType.verifyRoute, CurveType.isMlKem]

theorem zklogin_route_iff (c : CurveType) :
    c.verifyRoute = .zkLoginBundle ↔ c.isZkLogin = true := by
  cases c <;> simp [CurveType.verifyRoute, CurveType.isZkLogin]

end LazaCrypto