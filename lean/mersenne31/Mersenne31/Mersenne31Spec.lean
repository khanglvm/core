namespace Mersenne31

/-- The Mersenne31 prime modulus `P = 2^31 - 1 = 2147483647`. -/
def P : Nat := 2147483647

/-- Canonical field element predicate: `0 <= x < P`. -/
def isCanonical (x : Nat) : Prop := x < P

/--
Fast bit-shift reduction modulo `P = 2^31 - 1`:
splits `x` into its low 31 bits `(x &&& P)` and high bits `(x >>> 31)`,
adds them (using `2^31 = P + 1 ≡ 1 (mod P)`), and performs one conditional subtraction.
Exact for every `x < P * P` (including every product `a * b` of canonical elements).
-/
def m31ReduceFast (x : Nat) : Nat :=
  let s := (x &&& P) + (x >>> 31)
  if s >= P then s - P else s

/-- Canonical Mersenne31 addition: `(a + b) mod P` using a single conditional subtraction. -/
def m31Add (a b : Nat) : Nat :=
  let s := a + b
  if s >= P then s - P else s

/-- Canonical Mersenne31 negation: `(-a) mod P`. -/
def m31Neg (a : Nat) : Nat :=
  if a == 0 then 0 else P - a

/-- Canonical Mersenne31 subtraction: `(a - b) mod P`. -/
def m31Sub (a b : Nat) : Nat :=
  if a >= b then a - b else a + P - b

/-- Canonical Mersenne31 multiplication via fast bit-shift reduction `m31ReduceFast`. -/
def m31Mul (a b : Nat) : Nat :=
  m31ReduceFast (a * b)

/-! ### Formal Theorem Statement Specifications (Locked Spec Pattern) -/

def FastReduceEqModStmt : Prop :=
  ∀ x : Nat, x < P * P → m31ReduceFast x = x % P

def AddClosureStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → isCanonical (m31Add a b)

def SubClosureStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → isCanonical (m31Sub a b)

def NegClosureStmt : Prop :=
  ∀ a : Nat, isCanonical a → isCanonical (m31Neg a)

def MulClosureStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → isCanonical (m31Mul a b)

def AddEqModStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → m31Add a b = (a + b) % P

def SubEqModStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → m31Sub a b = (a + (P - b)) % P

def MulEqModStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → m31Mul a b = (a * b) % P

def AddCommStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → m31Add a b = m31Add b a

def AddAssocStmt : Prop :=
  ∀ a b c : Nat, isCanonical a → isCanonical b → isCanonical c →
    m31Add (m31Add a b) c = m31Add a (m31Add b c)

def AddNegStmt : Prop :=
  ∀ a : Nat, isCanonical a → m31Add a (m31Neg a) = 0

def AddSubCancelStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → m31Sub (m31Add a b) b = a

def MulCommStmt : Prop :=
  ∀ a b : Nat, isCanonical a → isCanonical b → m31Mul a b = m31Mul b a

def MulAssocStmt : Prop :=
  ∀ a b c : Nat, isCanonical a → isCanonical b → isCanonical c →
    m31Mul (m31Mul a b) c = m31Mul a (m31Mul b c)

def LeftDistribStmt : Prop :=
  ∀ a b c : Nat, isCanonical a → isCanonical b → isCanonical c →
    m31Mul a (m31Add b c) = m31Add (m31Mul a b) (m31Mul a c)

def RightDistribStmt : Prop :=
  ∀ a b c : Nat, isCanonical a → isCanonical b → isCanonical c →
    m31Mul (m31Add a b) c = m31Add (m31Mul a c) (m31Mul b c)

end Mersenne31
