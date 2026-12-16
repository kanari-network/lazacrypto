/-
Abstract model for prefix-based key-format extraction.

Models the first-match-wins prefix stripping used by `keys::format::extract_raw_key`:
prefixes are checked in priority order (specific before base). This proves the
selection logic is deterministic and fail-closed (no match => original input).

IMPORTANT LIMITS:
- Abstract list model, not a proof of the Rust implementation or of constant-time
  execution. Functional/selection behavior only.
-/
namespace LazaCrypto.Format

def stripPrefix? (p xs : List Nat) : Option (List Nat) :=
  if p.isPrefixOf xs then some (xs.drop p.length) else none

/-- First matching prefix wins (priority order). -/
def extractByPrefixes : List (List Nat) → List Nat → List Nat
  | [], xs => xs
  | p :: ps, xs =>
      match stripPrefix? p xs with
      | some rest => rest
      | none => extractByPrefixes ps xs

/-- No configured prefixes means no stripping. -/
theorem extractByPrefixes_nil (xs : List Nat) :
    extractByPrefixes [] xs = xs := by
  rfl

/-- A matching head prefix is stripped (first-match wins). -/
theorem extractByPrefixes_head_match (p : List Nat) (ps : List (List Nat)) (xs rest : List Nat)
    (h : stripPrefix? p xs = some rest) :
    extractByPrefixes (p :: ps) xs = rest := by
  simp [extractByPrefixes, h]

/-- A non-matching head prefix falls through to the tail. -/
theorem extractByPrefixes_head_nomatch (p : List Nat) (ps : List (List Nat)) (xs : List Nat)
    (h : stripPrefix? p xs = none) :
    extractByPrefixes (p :: ps) xs = extractByPrefixes ps xs := by
  simp [extractByPrefixes, h]

/-- If no prefix matches, extraction is fail-closed (returns input unchanged). -/
theorem extractByPrefixes_nomatch (ps : List (List Nat)) (xs : List Nat)
    (h : ∀ p ∈ ps, stripPrefix? p xs = none) :
    extractByPrefixes ps xs = xs := by
  induction ps with
  | nil => rfl
  | cons p ps ih =>
      have hp : stripPrefix? p xs = none := h p (by simp)
      have hps : ∀ q ∈ ps, stripPrefix? q xs = none := by
        intro q hq
        exact h q (by simp [hq])
      simp [extractByPrefixes, hp, ih hps]

/-- Result is either unchanged or a suffix produced by some matching prefix. -/
theorem extractByPrefixes_result (ps : List (List Nat)) (xs : List Nat) :
    extractByPrefixes ps xs = xs ∨
      ∃ p ∈ ps, stripPrefix? p xs = some (extractByPrefixes ps xs) := by
  induction ps with
  | nil => simp [extractByPrefixes]
  | cons p ps ih =>
      cases hsp : stripPrefix? p xs with
      | some rest =>
          right
          exact ⟨p, by simp, by simp [extractByPrefixes, hsp]⟩
      | none =>
          have := ih
          cases this with
          | inl hxs =>
              left
              simp [extractByPrefixes, hsp, hxs]
          | inr hfound =>
              rcases hfound with ⟨q, hqmem, hq⟩
              right
              exact ⟨q, by simp [hqmem], by simp [extractByPrefixes, hsp, hq]⟩

end LazaCrypto.Format
