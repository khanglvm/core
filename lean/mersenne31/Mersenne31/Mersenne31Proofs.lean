import Mersenne31.Mersenne31Spec

namespace Mersenne31

private theorem p_eq_pow_sub_one : P = 2 ^ 31 - 1 := by decide

private theorem two_pow_31_eq : 2 ^ 31 = P + 1 := by decide

private theorem and_p_eq_mod (x : Nat) : x &&& P = x % 2 ^ 31 := by
  rw [p_eq_pow_sub_one]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and, Nat.testBit_mod_two_pow, Nat.testBit_two_pow_sub_one]
  by_cases hi : i < 31
  · simp [hi]
  · simp [hi]

private theorem shift_31_eq_div (x : Nat) : x >>> 31 = x / 2 ^ 31 := by
  exact Nat.shiftRight_eq_div_pow x 31

private theorem mul_mod_right_cancel (a b : Nat) : (a * (b % P)) % P = (a * b) % P := by
  rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]

private theorem mul_mod_left_cancel (a b : Nat) : ((a % P) * b) % P = (a * b) % P := by
  rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]

/-- Core algebraic identity: `(x % 2^31) + (x / 2^31) ≡ x (mod P)` for all `x : Nat`. -/
private theorem split_mod_p (x : Nat) : ((x &&& P) + (x >>> 31)) % P = x % P := by
  rw [and_p_eq_mod, shift_31_eq_div]
  have hdiv : 2 ^ 31 * (x / 2 ^ 31) + x % 2 ^ 31 = x := Nat.div_add_mod x (2 ^ 31)
  have hdecomp : x = (x % 2 ^ 31 + x / 2 ^ 31) + P * (x / 2 ^ 31) := by
    have hmul : 2 ^ 31 * (x / 2 ^ 31) = P * (x / 2 ^ 31) + (x / 2 ^ 31) := by
      rw [two_pow_31_eq, Nat.add_mul, Nat.one_mul]
    omega
  conv => rhs; rw [hdecomp]
  rw [Nat.add_mul_mod_self_left]

/-- Exact equivalence of fast bit-shift reduction to `Nat.mod _ (2^31 - 1)` for all `x < P * P`. -/
theorem fast_reduce_eq_mod : FastReduceEqModStmt := by
  intro x hx
  unfold m31ReduceFast
  dsimp only
  have hmod : ((x &&& P) + (x >>> 31)) % P = x % P := split_mod_p x
  have hlo : x &&& P ≤ P := by
    rw [and_p_eq_mod]
    have hlt : x % 2 ^ 31 < 2 ^ 31 := Nat.mod_lt x (by decide)
    have h2 : 2 ^ 31 = P + 1 := two_pow_31_eq
    omega
  have hhi : x >>> 31 < P := by
    rw [shift_31_eq_div]
    apply Nat.div_lt_of_lt_mul
    have hpmul : P * P ≤ 2 ^ 31 * P := by
      rw [two_pow_31_eq]
      exact Nat.mul_le_mul_right P (by omega)
    omega
  by_cases hge : (x &&& P) + (x >>> 31) ≥ P
  · simp only [hge, ↓reduceIte]
    have hsub_lt : (x &&& P) + (x >>> 31) - P < P := by omega
    have hs_eq : (x &&& P) + (x >>> 31) = ((x &&& P) + (x >>> 31) - P) + P := by omega
    rw [← hmod]
    conv => rhs; rw [hs_eq]
    rw [Nat.add_mod_right, Nat.mod_eq_of_lt hsub_lt]
  · simp only [hge, ↓reduceIte]
    have hlt : (x &&& P) + (x >>> 31) < P := by omega
    rw [← hmod, Nat.mod_eq_of_lt hlt]

theorem m31_add_eq_mod : AddEqModStmt := by
  intro a b ha hb
  unfold m31Add isCanonical at *
  dsimp only
  by_cases hge : a + b ≥ P
  · simp only [hge, ↓reduceIte]
    have hlt : a + b - P < P := by omega
    have heq : a + b = (a + b - P) + P := by omega
    conv => rhs; rw [heq]
    rw [Nat.add_mod_right, Nat.mod_eq_of_lt hlt]
  · simp only [hge, ↓reduceIte]
    have hlt : a + b < P := by omega
    rw [Nat.mod_eq_of_lt hlt]

theorem m31_sub_eq_mod : SubEqModStmt := by
  intro a b ha hb
  unfold m31Sub isCanonical at *
  by_cases hge : a ≥ b
  · simp only [hge, ↓reduceIte]
    have hlt : a - b < P := by omega
    have heq : a + (P - b) = (a - b) + P := by omega
    rw [heq, Nat.add_mod_right, Nat.mod_eq_of_lt hlt]
  · simp only [hge, ↓reduceIte]
    have hlt : a + P - b < P := by omega
    have heq : a + (P - b) = a + P - b := by omega
    rw [heq, Nat.mod_eq_of_lt hlt]

theorem m31_mul_eq_mod : MulEqModStmt := by
  intro a b ha hb
  unfold m31Mul isCanonical at *
  have hprod : a * b < P * P := Nat.mul_lt_mul_of_lt_of_lt ha hb
  exact fast_reduce_eq_mod (a * b) hprod

theorem m31_add_closure : AddClosureStmt := by
  intro a b ha hb
  rw [isCanonical, m31_add_eq_mod a b ha hb]
  exact Nat.mod_lt (a + b) (by decide)

theorem m31_sub_closure : SubClosureStmt := by
  intro a b ha hb
  rw [isCanonical, m31_sub_eq_mod a b ha hb]
  exact Nat.mod_lt (a + (P - b)) (by decide)

theorem m31_neg_closure : NegClosureStmt := by
  intro a ha
  unfold m31Neg isCanonical at *
  by_cases h0 : a = 0
  · simp [h0]; decide
  · simp [h0]; omega

theorem m31_mul_closure : MulClosureStmt := by
  intro a b ha hb
  rw [isCanonical, m31_mul_eq_mod a b ha hb]
  exact Nat.mod_lt (a * b) (by decide)

theorem m31_add_comm : AddCommStmt := by
  intro a b ha hb
  rw [m31_add_eq_mod a b ha hb, m31_add_eq_mod b a hb ha, Nat.add_comm]

theorem m31_add_assoc : AddAssocStmt := by
  intro a b c ha hb hc
  have hab : isCanonical (m31Add a b) := m31_add_closure a b ha hb
  have hbc : isCanonical (m31Add b c) := m31_add_closure b c hb hc
  rw [m31_add_eq_mod (m31Add a b) c hab hc, m31_add_eq_mod a b ha hb]
  rw [m31_add_eq_mod a (m31Add b c) ha hbc, m31_add_eq_mod b c hb hc]
  rw [Nat.mod_add_mod, Nat.add_mod_mod, Nat.add_assoc]

theorem m31_add_neg : AddNegStmt := by
  intro a ha
  have hna : isCanonical (m31Neg a) := m31_neg_closure a ha
  rw [m31_add_eq_mod a (m31Neg a) ha hna]
  unfold m31Neg isCanonical at *
  by_cases h0 : a = 0
  · simp [h0]
  · simp [h0]
    have heq : a + (P - a) = P := by omega
    rw [heq, Nat.mod_self]

theorem m31_add_sub_cancel : AddSubCancelStmt := by
  intro a b ha hb
  have hab : isCanonical (m31Add a b) := m31_add_closure a b ha hb
  rw [m31_sub_eq_mod (m31Add a b) b hab hb, m31_add_eq_mod a b ha hb]
  rw [Nat.mod_add_mod]
  unfold isCanonical at *
  have heq : a + b + (P - b) = a + P := by omega
  rw [heq, Nat.add_mod_right, Nat.mod_eq_of_lt ha]

theorem m31_mul_comm : MulCommStmt := by
  intro a b ha hb
  rw [m31_mul_eq_mod a b ha hb, m31_mul_eq_mod b a hb ha, Nat.mul_comm]

theorem m31_mul_assoc : MulAssocStmt := by
  intro a b c ha hb hc
  have hab : isCanonical (m31Mul a b) := m31_mul_closure a b ha hb
  have hbc : isCanonical (m31Mul b c) := m31_mul_closure b c hb hc
  rw [m31_mul_eq_mod (m31Mul a b) c hab hc, m31_mul_eq_mod a b ha hb]
  rw [m31_mul_eq_mod a (m31Mul b c) ha hbc, m31_mul_eq_mod b c hb hc]
  rw [mul_mod_left_cancel, mul_mod_right_cancel, Nat.mul_assoc]

theorem m31_left_distrib : LeftDistribStmt := by
  intro a b c ha hb hc
  have hbc : isCanonical (m31Add b c) := m31_add_closure b c hb hc
  have hab : isCanonical (m31Mul a b) := m31_mul_closure a b ha hb
  have hac : isCanonical (m31Mul a c) := m31_mul_closure a c ha hc
  rw [m31_mul_eq_mod a (m31Add b c) ha hbc, m31_add_eq_mod b c hb hc]
  rw [m31_add_eq_mod (m31Mul a b) (m31Mul a c) hab hac]
  rw [m31_mul_eq_mod a b ha hb, m31_mul_eq_mod a c ha hc]
  rw [mul_mod_right_cancel, Nat.mul_add, Nat.add_mod]

theorem m31_right_distrib : RightDistribStmt := by
  intro a b c ha hb hc
  have hab : isCanonical (m31Add a b) := m31_add_closure a b ha hb
  have hac : isCanonical (m31Mul a c) := m31_mul_closure a c ha hc
  have hbc : isCanonical (m31Mul b c) := m31_mul_closure b c hb hc
  rw [m31_mul_eq_mod (m31Add a b) c hab hc, m31_add_eq_mod a b ha hb]
  rw [m31_add_eq_mod (m31Mul a c) (m31Mul b c) hac hbc]
  rw [m31_mul_eq_mod a c ha hc, m31_mul_eq_mod b c hb hc]
  rw [mul_mod_left_cancel, Nat.add_mul, Nat.add_mod]

end Mersenne31
