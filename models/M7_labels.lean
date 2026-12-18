/-
  FrankenOS Formal Model M7 (LAB.10 G1, fos-4onb, plan §22.6 & §29.7).
  Subject: The label algebra (SEC.04).
  Covers: Bounded join-semilattice laws (commutativity, associativity,
          idempotence, partial-order reflexivity/antisymmetry/transitivity,
          least upper bound for incomparable compartments) and proof that
          declassification with an explicit receipt is the ONLY downward
          confidentiality path.
  NON-CLAIMS (explicit boundary, plan §29.7):
    - Does NOT cover timing or other covert channels.
    - Finite fixture verification supplies no native hardware evidence.
-/

namespace FosLabelAlgebra

/-- Finite 2-compartment confidentiality lattice (4 elements):
    Public = 0b00, Alpha = 0b01, Beta = 0b10, AlphaBeta = 0b11. -/
structure Label where
  bits : BitVec 2
  deriving DecidableEq, Repr

def Public : Label := ⟨0#2⟩
def Alpha : Label := ⟨1#2⟩
def Beta : Label := ⟨2#2⟩
def AlphaBeta : Label := ⟨3#2⟩

def join (a b : Label) : Label :=
  ⟨a.bits ||| b.bits⟩

def flowsTo (src dst : Label) : Bool :=
  (src.bits &&& dst.bits) == src.bits

inductive FlowStep : Label → Label → Type where
  | direct (src dst : Label) (h : flowsTo src dst = true) : FlowStep src dst
  | declassify (src dst : Label) (receiptId : Nat) : FlowStep src dst

def FlowStep.isDeclassify {src dst : Label} : FlowStep src dst → Bool
  | .direct _ _ _ => false
  | .declassify _ _ _ => true

def FlowStep.receipt? {src dst : Label} : FlowStep src dst → Option Nat
  | .direct _ _ _ => none
  | .declassify _ _ r => some r

private theorem label_eq_iff (a b : Label) : a = b ↔ a.bits = b.bits := by
  cases a; cases b; simp

theorem join_comm (a b : Label) : join a b = join b a := by
  cases a with | mk ab =>
  cases b with | mk bb =>
  simp [join]
  revert ab bb
  decide

theorem join_idem (a : Label) : join a a = a := by
  cases a with | mk ab =>
  simp [join]

theorem join_assoc (a b c : Label) :
    join (join a b) c = join a (join b c) := by
  cases a with | mk ab =>
  cases b with | mk bb =>
  cases c with | mk cb =>
  simp [join]
  revert ab bb cb
  decide

theorem flowsTo_refl (a : Label) : flowsTo a a = true := by
  cases a with | mk ab =>
  simp [flowsTo]

theorem flowsTo_antisymm (a b : Label)
    (h1 : flowsTo a b = true) (h2 : flowsTo b a = true) : a = b := by
  cases a with | mk ab =>
  cases b with | mk bb =>
  rw [label_eq_iff]
  simp only [flowsTo] at h1 h2
  revert ab bb h1 h2
  decide

theorem flowsTo_trans (a b c : Label)
    (h1 : flowsTo a b = true) (h2 : flowsTo b c = true) : flowsTo a c = true := by
  cases a with | mk ab =>
  cases b with | mk bb =>
  cases c with | mk cb =>
  simp only [flowsTo] at h1 h2 ⊢
  revert ab bb cb h1 h2
  decide

theorem join_upper_left (a b : Label) : flowsTo a (join a b) = true := by
  cases a with | mk ab =>
  cases b with | mk bb =>
  simp [flowsTo, join]
  revert ab bb
  decide

theorem join_upper_right (a b : Label) : flowsTo b (join a b) = true := by
  cases a with | mk ab =>
  cases b with | mk bb =>
  simp [flowsTo, join]
  revert ab bb
  decide

theorem join_least_upper_bound (a b c : Label)
    (ha : flowsTo a c = true) (hb : flowsTo b c = true) :
    flowsTo (join a b) c = true := by
  cases a with | mk ab =>
  cases b with | mk bb =>
  cases c with | mk cb =>
  simp only [flowsTo, join] at ha hb ⊢
  revert ab bb cb ha hb
  decide

/-- Exact `fos-4onb` Notes property: incomparable compartments Alpha and Beta
    yield the identical least upper bound AlphaBeta in both join orders. -/
theorem incomparable_lub_symmetric :
    flowsTo Alpha Beta = false ∧
    flowsTo Beta Alpha = false ∧
    join Alpha Beta = AlphaBeta ∧
    join Beta Alpha = AlphaBeta := by
  decide

/-- Downward flow without `flowsTo src dst = true` is impossible via `.direct`;
    every downward `FlowStep` MUST be an explicit `.declassify` carrying a receipt. -/
theorem downward_flow_requires_declassify {src dst : Label}
    (hdown : flowsTo src dst = false) (step : FlowStep src dst) :
    step.isDeclassify = true ∧ (step.receipt?).isSome = true := by
  cases step with
  | direct hflow =>
    rw [hdown] at hflow
    cases hflow
  | declassify r =>
    simp [FlowStep.isDeclassify, FlowStep.receipt?]

end FosLabelAlgebra
