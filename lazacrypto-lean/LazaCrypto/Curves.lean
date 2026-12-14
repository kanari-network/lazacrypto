-- Curve/classification model mirrored from crates/laza-crypto/src/keys.rs.
-- Model only (not a cryptographic hardness proof).

namespace LazaCrypto

/-- Mirrors `CurveType` in Rust. -/
inductive CurveType where
  | K256
  | P256
  | P384
  | P521
  | Ed25519
  | Dilithium2
  | Dilithium3
  | Dilithium5
  | SphincsPlusSha256Robust
  | Falcon512
  | Falcon1024
  | MlKem512
  | MlKem768
  | MlKem1024
  | Ed25519Dilithium3
  | K256Dilithium3
  | ZkLogin
deriving DecidableEq, Repr

def CurveType.tag : CurveType -> String
  | .K256 => "K256"
  | .P256 => "P256"
  | .P384 => "P384"
  | .P521 => "P521"
  | .Ed25519 => "Ed25519"
  | .Dilithium2 => "Dilithium2"
  | .Dilithium3 => "Dilithium3"
  | .Dilithium5 => "Dilithium5"
  | .SphincsPlusSha256Robust => "SphincsPlusSha256Robust"
  | .Falcon512 => "Falcon512"
  | .Falcon1024 => "Falcon1024"
  | .MlKem512 => "MlKem512"
  | .MlKem768 => "MlKem768"
  | .MlKem1024 => "MlKem1024"
  | .Ed25519Dilithium3 => "Ed25519Dilithium3"
  | .K256Dilithium3 => "K256Dilithium3"
  | .ZkLogin => "ZkLogin"

def CurveType.parseTag? : String -> Option CurveType
  | "K256" => some .K256
  | "P256" => some .P256
  | "P384" => some .P384
  | "P521" => some .P521
  | "Ed25519" => some .Ed25519
  | "Dilithium2" => some .Dilithium2
  | "Dilithium3" => some .Dilithium3
  | "Dilithium5" => some .Dilithium5
  | "SphincsPlusSha256Robust" => some .SphincsPlusSha256Robust
  | "Falcon512" => some .Falcon512
  | "FnDsa512" => some .Falcon512
  | "FN-DSA-512" => some .Falcon512
  | "Falcon1024" => some .Falcon1024
  | "FnDsa1024" => some .Falcon1024
  | "FN-DSA-1024" => some .Falcon1024
  | "MlKem512" => some .MlKem512
  | "ML-KEM-512" => some .MlKem512
  | "MlKem768" => some .MlKem768
  | "ML-KEM-768" => some .MlKem768
  | "MlKem1024" => some .MlKem1024
  | "ML-KEM-1024" => some .MlKem1024
  | "Ed25519Dilithium3" => some .Ed25519Dilithium3
  | "K256Dilithium3" => some .K256Dilithium3
  | "ZkLogin" => some .ZkLogin
  | _ => none

def CurveType.isPostQuantum : CurveType -> Bool
  | .Dilithium2 | .Dilithium3 | .Dilithium5
  | .SphincsPlusSha256Robust | .Falcon512 | .Falcon1024
  | .MlKem512 | .MlKem768 | .MlKem1024
  | .Ed25519Dilithium3 | .K256Dilithium3 => true
  | _ => false

def CurveType.isHybrid : CurveType -> Bool
  | .Ed25519Dilithium3 | .K256Dilithium3 => true
  | _ => false

def CurveType.isClassical : CurveType -> Bool
  | .K256 | .P256 | .P384 | .P521 | .Ed25519 => true
  | _ => false

def CurveType.isZkLogin : CurveType -> Bool
  | .ZkLogin => true
  | _ => false

def CurveType.isMlKem : CurveType -> Bool
  | .MlKem512 | .MlKem768 | .MlKem1024 => true
  | _ => false

def CurveType.securityLevel : CurveType -> Nat
  | .K256 | .P256 | .Ed25519 => 3
  | .P384 => 4
  | .P521 => 5
  | .Dilithium2 => 4
  | .Dilithium3 | .Dilithium5 | .SphincsPlusSha256Robust => 5
  | .Falcon512 => 1
  | .Falcon1024 => 5
  | .MlKem512 => 1
  | .MlKem768 => 3
  | .MlKem1024 => 5
  | .Ed25519Dilithium3 | .K256Dilithium3 => 5
  | .ZkLogin => 5

def CurveType.supportsKeypairGeneration : CurveType -> Bool
  | .ZkLogin => false
  | _ => true

def CurveType.supportsDirectMessageSigning : CurveType -> Bool
  | .ZkLogin | .MlKem512 | .MlKem768 | .MlKem1024 => false
  | _ => true

def CurveType.requiresPqcComponent : CurveType -> Bool :=
  CurveType.isPostQuantum

def CurveType.requiresClassicalComponent : CurveType -> Bool
  | c => c.isClassical || c.isHybrid

theorem parseTag_tag (c : CurveType) : CurveType.parseTag? c.tag = some c := by
  cases c <;> rfl

theorem hybrid_implies_post_quantum (c : CurveType) : c.isHybrid = true -> c.isPostQuantum = true := by
  cases c <;> simp [CurveType.isHybrid, CurveType.isPostQuantum]

theorem hybrid_implies_classical_component (c : CurveType) : c.isHybrid = true -> c.requiresClassicalComponent = true := by
  cases c <;> simp [CurveType.isHybrid, CurveType.requiresClassicalComponent, CurveType.isClassical]

theorem classical_not_post_quantum (c : CurveType) : c.isClassical = true -> c.isPostQuantum = false := by
  cases c <;> simp [CurveType.isClassical, CurveType.isPostQuantum]

theorem post_quantum_not_classical (c : CurveType) : c.isPostQuantum = true -> c.isClassical = false := by
  cases c <;> simp [CurveType.isClassical, CurveType.isPostQuantum]

theorem zklogin_not_post_quantum : CurveType.ZkLogin.isPostQuantum = false := by rfl
theorem zklogin_not_hybrid : CurveType.ZkLogin.isHybrid = false := by rfl
theorem zklogin_not_classical : CurveType.ZkLogin.isClassical = false := by rfl
theorem zklogin_not_signable : CurveType.ZkLogin.supportsDirectMessageSigning = false := by rfl

theorem mlkem_is_post_quantum (c : CurveType) : c.isMlKem = true -> c.isPostQuantum = true := by
  cases c <;> simp [CurveType.isMlKem, CurveType.isPostQuantum]

theorem mlkem_not_hybrid (c : CurveType) : c.isMlKem = true -> c.isHybrid = false := by
  cases c <;> simp [CurveType.isMlKem, CurveType.isHybrid]

theorem mlkem_not_classical (c : CurveType) : c.isMlKem = true -> c.isClassical = false := by
  cases c <;> simp [CurveType.isMlKem, CurveType.isClassical]

theorem mlkem_not_signable (c : CurveType) :
    c.isMlKem = true -> c.supportsDirectMessageSigning = false := by
  cases c <;> simp [CurveType.isMlKem, CurveType.supportsDirectMessageSigning]

theorem mlkem_aliases_parse :
    CurveType.parseTag? "ML-KEM-512" = some .MlKem512 ∧
    CurveType.parseTag? "ML-KEM-768" = some .MlKem768 ∧
    CurveType.parseTag? "ML-KEM-1024" = some .MlKem1024 := by
  constructor
  · rfl
  · constructor <;> rfl
theorem zklogin_not_generatable : CurveType.ZkLogin.supportsKeypairGeneration = false := by rfl

theorem securityLevel_pos (c : CurveType) : 0 < c.securityLevel := by
  cases c <;> decide

theorem securityLevel_le_5 (c : CurveType) : c.securityLevel <= 5 := by
  cases c <;> decide

theorem falcon512_aliases_parse :
    CurveType.parseTag? "FnDsa512" = some .Falcon512 ∧
    CurveType.parseTag? "FN-DSA-512" = some .Falcon512 := by
  constructor <;> rfl

theorem falcon1024_aliases_parse :
    CurveType.parseTag? "FnDsa1024" = some .Falcon1024 ∧
    CurveType.parseTag? "FN-DSA-1024" = some .Falcon1024 := by
  constructor <;> rfl

theorem nonempty_tag (c : CurveType) : c.tag.length > 0 := by
  cases c <;> decide

theorem tag_injective {c₁ c₂ : CurveType} : c₁.tag = c₂.tag -> c₁ = c₂ := by
  cases c₁ <;> cases c₂ <;> simp [CurveType.tag]

theorem hybrid_not_classical (c : CurveType) : c.isHybrid = true -> c.isClassical = false := by
  cases c <;> simp [CurveType.isHybrid, CurveType.isClassical]

theorem securityLevel_classical (c : CurveType) : c.isClassical = true -> 3 <= c.securityLevel := by
  cases c <;> simp [CurveType.isClassical, CurveType.securityLevel]

theorem securityLevel_mlKem512 : CurveType.MlKem512.securityLevel = 1 := by rfl
theorem securityLevel_mlKem768 : CurveType.MlKem768.securityLevel = 3 := by rfl
theorem securityLevel_mlKem1024 : CurveType.MlKem1024.securityLevel = 5 := by rfl

theorem classification_cases (c : CurveType) :
    c.isClassical = true ∨ c.isHybrid = true ∨ c.isMlKem = true ∨ c.isZkLogin = true ∨
    (c.isPostQuantum = true ∧ c.isHybrid = false ∧ c.isMlKem = false ∧ c.isZkLogin = false) := by
  cases c <;>
    simp [CurveType.isClassical, CurveType.isHybrid, CurveType.isMlKem, CurveType.isZkLogin,
      CurveType.isPostQuantum]

end LazaCrypto