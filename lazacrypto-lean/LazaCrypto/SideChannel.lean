/-
Abstract side-channel model (documentation-grade formalization).

This file models a *constant-work comparison* shape: a fixed loop that visits
every position regardless of mismatch. It proves the abstract work count is
input-independent and that the decision is logical equality.

IMPORTANT LIMITS (modeled, not real-world proof):
- This is an abstract functional/step-count model, not a proof about compiled
  Rust machine code, LLVM lowering, CPU timing, caches, or upstream crates.
- It supports the security claim "the comparison shape is fixed-work in this
  model", but it does NOT by itself prove end-to-end side-channel resistance.
-/
namespace LazaCrypto.SideChannel

/-- Observable work result: a decision plus an abstract step count. -/
structure Obs (α : Type) where
  value : α
  steps : Nat
deriving Repr, DecidableEq

/-- Leaking (early-return) equality: stops at first mismatch. -/
def leakingEq : List Nat → List Nat → Obs Bool
  | [], [] => { value := true, steps := 0 }
  | x :: xs, y :: ys =>
      if x == y then
        let r := leakingEq xs ys
        { value := r.value, steps := r.steps + 1 }
      else
        { value := false, steps := 1 }
  | _, _ => { value := false, steps := 0 }

/-- Fixed-work equality: always checks `fuel` positions (caller passes length). -/
def fixedEqAux : List Nat → List Nat → Nat → Bool → Obs Bool
  | _, _, 0, acc => { value := acc, steps := 0 }
  | x :: xs, y :: ys, n + 1, acc =>
      let r := fixedEqAux xs ys n (acc && (x == y))
      { value := r.value, steps := r.steps + 1 }
  | [], [], n + 1, acc =>
      let r := fixedEqAux [] [] n acc
      { value := r.value, steps := r.steps + 1 }
  | _ :: _, [], n + 1, _ =>
      let r := fixedEqAux [] [] n false
      { value := r.value, steps := r.steps + 1 }
  | [], _ :: _, n + 1, _ =>
      let r := fixedEqAux [] [] n false
      { value := r.value, steps := r.steps + 1 }

def fixedEq (xs ys : List Nat) : Obs Bool :=
  fixedEqAux xs ys (max xs.length ys.length) true

/-- The fixed-work comparator performs exactly `fuel` steps. -/
theorem fixedEqAux_steps (xs ys : List Nat) (fuel : Nat) (acc : Bool) :
    (fixedEqAux xs ys fuel acc).steps = fuel := by
  induction fuel generalizing xs ys acc with
  | zero => simp [fixedEqAux]
  | succ n ih =>
      cases xs <;> cases ys <;> simp [fixedEqAux, ih]

/-- Work is input-independent for equal-length inputs (abstract constant-work). -/
theorem fixedEq_steps_eq (xs ys : List Nat) :
    (fixedEq xs ys).steps = max xs.length ys.length := by
  simp [fixedEq, fixedEqAux_steps]

-- Same-length inputs yield identical step counts regardless of values. -/
theorem fixedEq_constant_work_of_same_length
    (xs ys xs' ys' : List Nat)
    (h1 : xs.length = xs'.length) (h2 : ys.length = ys'.length) :
    (fixedEq xs ys).steps = (fixedEq xs' ys').steps := by
  simp [fixedEq_steps_eq, h1, h2]

/-- Fixed-work decision is logical list equality (equal-length case). -/
theorem fixedEqAux_value_eq (xs ys : List Nat) (acc : Bool) (h : xs.length = ys.length) :
    (fixedEqAux xs ys xs.length acc).value = (acc && decide (xs = ys)) := by
  induction xs generalizing ys acc with
  | nil =>
      cases ys with
      | nil => simp [fixedEqAux]
      | cons y ys => cases h
  | cons x xs ih =>
      cases ys with
      | nil => cases h
      | cons y ys =>
          have hlen : xs.length = ys.length := by simpa using h
          simp only [List.length_cons, fixedEqAux]
          rw [ih ys (acc && (x == y)) hlen]
          by_cases hxy : x = y
          · subst hxy
            by_cases htl : xs = ys
            · subst htl
              simp
            · simp [htl]
          · have hcons : (x :: xs = y :: ys) = False := by
              refine eq_false ?_
              intro hc
              cases hc
              exact hxy rfl
            simp [hxy, hcons]

theorem fixedEq_value_eq (xs ys : List Nat) (h : xs.length = ys.length) :
    (fixedEq xs ys).value = decide (xs = ys) := by
  have hmax : max xs.length ys.length = xs.length := by simp [h]
  unfold fixedEq
  rw [hmax]
  simpa using (fixedEqAux_value_eq xs ys true h)

/-- Leaking comparator returns the same decision but may stop early. -/
theorem leakingEq_value_eq (xs ys : List Nat) :
    (leakingEq xs ys).value = decide (xs = ys) := by
  induction xs generalizing ys with
  | nil =>
      cases ys <;> simp [leakingEq]
  | cons x xs ih =>
      cases ys with
      | nil => simp [leakingEq]
      | cons y ys =>
          by_cases hxy : x = y
          · subst hxy
            simp [leakingEq, ih]
          · have hne : ¬ (x :: xs = y :: ys) := by
              intro h
              injection h with hx _
              exact hxy hx
            simp [leakingEq, hxy, hne]

/-- A concrete witness: leaking comparison leaks work on early mismatch. -/
theorem leakingEq_early_exit_example :
    (leakingEq [1, 2, 3] [9, 2, 3]).steps = 1 := by
  native_decide

/-- Same inputs compared with fixed work take full length. -/
theorem fixedEq_full_work_example :
    (fixedEq [1, 2, 3] [9, 2, 3]).steps = 3 := by
  native_decide

end LazaCrypto.SideChannel
