import Mersenne31

open Mersenne31

def binaryVectorToJson (a b : Nat) : String :=
  s!"    \{\"a\": {a}, \"b\": {b}, \"add\": {m31Add a b}, \"sub\": {m31Sub a b}, \"mul\": {m31Mul a b}, \"neg_a\": {m31Neg a}}"

def reduceVectorToJson (x : Nat) : String :=
  s!"    \{\"x\": {x}, \"fast_reduce\": {m31ReduceFast x}, \"nat_mod\": {x % P}}"

def samplePairs : List (Nat × Nat) := [
  (0, 0),
  (0, 1),
  (1, 0),
  (1, 1),
  (0, 2147483646),
  (2147483646, 1),
  (2147483646, 2147483646),
  (2147483645, 2147483646),
  (1073741824, 1073741824),
  (1073741823, 1073741824),
  (123456789, 987654321),
  (2147483646, 1073741824),
  (42, 2147483605)
]

def sampleReduceInputs : List Nat := [
  0,
  1,
  2147483646,
  2147483647,
  2147483648,
  4294967293,
  4294967294,
  4294967295,
  4294967296,
  121932631112635269,
  4611686009837453316
]

def main : IO Unit := do
  let pairLines := String.intercalate ",\n" (samplePairs.map (fun (a, b) => binaryVectorToJson a b))
  let redLines := String.intercalate ",\n" (sampleReduceInputs.map reduceVectorToJson)
  let json := String.intercalate "\n" [
    "{",
    "  \"schema_version\": \"1.0.0\",",
    "  \"generated_by\": \"lean/mersenne31 (lake exe export-vectors)\",",
    s!"  \"modulus\": {P},",
    "  \"arithmetic_vectors\": [",
    pairLines,
    "  ],",
    "  \"fast_reduce_vectors\": [",
    redLines,
    "  ]",
    "}"
  ]
  IO.println json
