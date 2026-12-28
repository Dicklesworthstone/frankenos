/-
  FrankenOS Formal Model M7 (LAB.10 G1, fos-4onb, plan §22.6 & §29.7).
  Subject: The label algebra (SEC.04, FOS-INV-12).
  Covers:
    1. Bounded 2-compartment confidentiality join-semilattice (`Label`) with
       commutativity, associativity, idempotence, partial-order reflexivity /
       antisymmetry / transitivity, least upper bound for incomparable
       compartments, and proof that `.declassify` with an explicit receipt is
       the ONLY downward confidentiality path.
    2. Full 3-component `(Confidentiality, Integrity, Taint)` product lattice
       (`FullLabel`, plan §22.6): confidentiality set union, integrity total
       order (`system > operator > agent > vetted > untrusted`, min join),
       taint set union, full product semilattice laws, and strict separation
       theorems proving:
         - Confidentiality never falls without `.declassify` + receipt
           (not even via `.endorse` or `.sanitize`),
         - Integrity never rises without `.endorse` + receipt
           (not even via `.declassify` or `.sanitize`),
         - Taint never disappears without `.sanitize` + receipt
           (not even via `.declassify` or `.endorse`).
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

/-! ### Full `(Confidentiality, Integrity, Taint)` Product Lattice (Plan §22.6) -/

/-- Total order on integrity levels: system > operator > agent > vetted > untrusted. -/
inductive Integrity where
  | untrusted
  | vetted
  | agent
  | operator
  | system
  deriving DecidableEq, Repr

def Integrity.rank : Integrity → Nat
  | .untrusted => 0
  | .vetted    => 1
  | .agent     => 2
  | .operator  => 3
  | .system    => 4

def Integrity.min (a b : Integrity) : Integrity :=
  if a.rank <= b.rank then a else b

/-- Integrity flow direction: high integrity may flow to equal or lower integrity (`I(src) >= I(dst)`). -/
def Integrity.ge (src dst : Integrity) : Bool :=
  decide (dst.rank <= src.rank)

/-- Full 3-component label triple `(C, I, T)` per plan §22.6:
    `conf` = 2-bit confidentiality set (union),
    `integrity` = 5-level integrity total order (min),
    `taint` = 2-bit taint set (union, e.g. bit 0 = external-text, bit 1 = net-raw). -/
structure FullLabel where
  conf : BitVec 2
  integrity : Integrity
  taint : BitVec 2
  deriving DecidableEq, Repr

def bitSubset (a b : BitVec 2) : Bool :=
  (a &&& b) == a

def fullJoin (a b : FullLabel) : FullLabel :=
  ⟨a.conf ||| b.conf, Integrity.min a.integrity b.integrity, a.taint ||| b.taint⟩

def fullFlowsTo (src dst : FullLabel) : Bool :=
  bitSubset src.conf dst.conf &&
  Integrity.ge src.integrity dst.integrity &&
  bitSubset src.taint dst.taint

def FullPublicSystem : FullLabel := ⟨0#2, .system, 0#2⟩
def FullAlphaAgent : FullLabel := ⟨1#2, .agent, 0#2⟩
def FullPublicUntrustedExt : FullLabel := ⟨0#2, .untrusted, 1#2⟩
def FullPublicAgentClean : FullLabel := ⟨0#2, .agent, 0#2⟩

inductive FullFlowKind where
  | direct
  | declassify
  | endorse
  | sanitize
  deriving DecidableEq, Repr

/-- Every privileged exception changes ONLY its authorized axis:
    `.declassify` may lower `conf` (preserving `I` and `T` flow),
    `.endorse` may raise `integrity` (preserving `C` and `T` flow),
    `.sanitize` may clear `taint` (preserving `C` and `I` flow). -/
inductive FullFlowStep : FullLabel → FullLabel → Type where
  | direct (src dst : FullLabel) (h : fullFlowsTo src dst = true) : FullFlowStep src dst
  | declassify (src dst : FullLabel) (receiptId : Nat)
      (hInt : Integrity.ge src.integrity dst.integrity = true)
      (hTaint : bitSubset src.taint dst.taint = true) : FullFlowStep src dst
  | endorse (src dst : FullLabel) (receiptId : Nat)
      (hConf : bitSubset src.conf dst.conf = true)
      (hTaint : bitSubset src.taint dst.taint = true) : FullFlowStep src dst
  | sanitize (src dst : FullLabel) (receiptId : Nat)
      (hConf : bitSubset src.conf dst.conf = true)
      (hInt : Integrity.ge src.integrity dst.integrity = true) : FullFlowStep src dst

def FullFlowStep.kind {src dst : FullLabel} : FullFlowStep src dst → FullFlowKind
  | .direct _ _ _ => .direct
  | .declassify _ _ _ _ _ => .declassify
  | .endorse _ _ _ _ _ => .endorse
  | .sanitize _ _ _ _ _ => .sanitize

def FullFlowStep.receipt? {src dst : FullLabel} : FullFlowStep src dst → Option Nat
  | .direct _ _ _ => none
  | .declassify _ _ r _ _ => some r
  | .endorse _ _ r _ _ => some r
  | .sanitize _ _ r _ _ => some r

-- Componentwise helper lemmas (fast & exact without enumerating 80^3 triples)
private theorem bv2_or_comm (a b : BitVec 2) : (a ||| b) = (b ||| a) := by
  revert a b; decide
private theorem bv2_or_idem (a : BitVec 2) : (a ||| a) = a := by
  revert a; decide
private theorem bv2_or_assoc (a b c : BitVec 2) : ((a ||| b) ||| c) = (a ||| (b ||| c)) := by
  revert a b c; decide
private theorem bv2_sub_refl (a : BitVec 2) : bitSubset a a = true := by
  revert a; decide
private theorem bv2_sub_antisymm (a b : BitVec 2)
    (h1 : bitSubset a b = true) (h2 : bitSubset b a = true) : a = b := by
  revert a b h1 h2; decide
private theorem bv2_sub_trans (a b c : BitVec 2)
    (h1 : bitSubset a b = true) (h2 : bitSubset b c = true) : bitSubset a c = true := by
  revert a b c h1 h2; decide
private theorem bv2_sub_or_left (a b : BitVec 2) : bitSubset a (a ||| b) = true := by
  revert a b; decide
private theorem bv2_sub_or_right (a b : BitVec 2) : bitSubset b (a ||| b) = true := by
  revert a b; decide
private theorem bv2_sub_lub (a b c : BitVec 2)
    (ha : bitSubset a c = true) (hb : bitSubset b c = true) : bitSubset (a ||| b) c = true := by
  revert a b c ha hb; decide

private theorem int_min_comm (a b : Integrity) : Integrity.min a b = Integrity.min b a := by
  cases a <;> cases b <;> decide
private theorem int_min_idem (a : Integrity) : Integrity.min a a = a := by
  cases a <;> decide
private theorem int_min_assoc (a b c : Integrity) :
    Integrity.min (Integrity.min a b) c = Integrity.min a (Integrity.min b c) := by
  cases a <;> cases b <;> cases c <;> decide
private theorem int_ge_refl (a : Integrity) : Integrity.ge a a = true := by
  cases a <;> decide
private theorem int_ge_antisymm (a b : Integrity)
    (h1 : Integrity.ge a b = true) (h2 : Integrity.ge b a = true) : a = b := by
  cases a <;> cases b <;> simp_all [Integrity.ge, Integrity.rank]
private theorem int_ge_trans (a b c : Integrity)
    (h1 : Integrity.ge a b = true) (h2 : Integrity.ge b c = true) : Integrity.ge a c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [Integrity.ge, Integrity.rank]
private theorem int_ge_min_left (a b : Integrity) : Integrity.ge a (Integrity.min a b) = true := by
  cases a <;> cases b <;> decide
private theorem int_ge_min_right (a b : Integrity) : Integrity.ge b (Integrity.min a b) = true := by
  cases a <;> cases b <;> decide
private theorem int_ge_lub (a b c : Integrity)
    (ha : Integrity.ge a c = true) (hb : Integrity.ge b c = true) :
    Integrity.ge (Integrity.min a b) c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [Integrity.ge, Integrity.min, Integrity.rank]

theorem full_join_comm (a b : FullLabel) : fullJoin a b = fullJoin b a := by
  cases a; cases b
  simp only [fullJoin, FullLabel.mk.injEq]
  exact ⟨bv2_or_comm _ _, int_min_comm _ _, bv2_or_comm _ _⟩

theorem full_join_idem (a : FullLabel) : fullJoin a a = a := by
  cases a
  simp only [fullJoin, FullLabel.mk.injEq]
  exact ⟨bv2_or_idem _, int_min_idem _, bv2_or_idem _⟩

theorem full_join_assoc (a b c : FullLabel) :
    fullJoin (fullJoin a b) c = fullJoin a (fullJoin b c) := by
  cases a; cases b; cases c
  simp only [fullJoin, FullLabel.mk.injEq]
  exact ⟨bv2_or_assoc _ _ _, int_min_assoc _ _ _, bv2_or_assoc _ _ _⟩

theorem full_flowsTo_refl (a : FullLabel) : fullFlowsTo a a = true := by
  cases a
  simp [fullFlowsTo, bv2_sub_refl, int_ge_refl]

theorem full_flowsTo_antisymm (a b : FullLabel)
    (h1 : fullFlowsTo a b = true) (h2 : fullFlowsTo b a = true) : a = b := by
  cases a; cases b
  simp only [fullFlowsTo, Bool.and_eq_true] at h1 h2
  simp only [FullLabel.mk.injEq]
  exact ⟨bv2_sub_antisymm _ _ h1.1.1 h2.1.1,
         int_ge_antisymm _ _ h1.1.2 h2.1.2,
         bv2_sub_antisymm _ _ h1.2 h2.2⟩

theorem full_flowsTo_trans (a b c : FullLabel)
    (h1 : fullFlowsTo a b = true) (h2 : fullFlowsTo b c = true) : fullFlowsTo a c = true := by
  cases a; cases b; cases c
  simp only [fullFlowsTo, Bool.and_eq_true] at h1 h2 ⊢
  exact ⟨⟨bv2_sub_trans _ _ _ h1.1.1 h2.1.1,
          int_ge_trans _ _ _ h1.1.2 h2.1.2⟩,
         bv2_sub_trans _ _ _ h1.2 h2.2⟩

theorem full_join_upper_left (a b : FullLabel) : fullFlowsTo a (fullJoin a b) = true := by
  cases a; cases b
  simp [fullFlowsTo, fullJoin, bv2_sub_or_left, int_ge_min_left]

theorem full_join_upper_right (a b : FullLabel) : fullFlowsTo b (fullJoin a b) = true := by
  cases a; cases b
  simp [fullFlowsTo, fullJoin, bv2_sub_or_right, int_ge_min_right]

theorem full_join_least_upper_bound (a b c : FullLabel)
    (ha : fullFlowsTo a c = true) (hb : fullFlowsTo b c = true) :
    fullFlowsTo (fullJoin a b) c = true := by
  cases a; cases b; cases c
  simp only [fullFlowsTo, fullJoin, Bool.and_eq_true] at ha hb ⊢
  exact ⟨⟨bv2_sub_lub _ _ _ ha.1.1 hb.1.1,
          int_ge_lub _ _ _ ha.1.2 hb.1.2⟩,
         bv2_sub_lub _ _ _ ha.2 hb.2⟩

/-- Confidentiality NEVER silently falls: neither `.direct`, `.endorse`, nor `.sanitize`
    can drop a confidentiality compartment; ONLY `.declassify` with a receipt can. -/
theorem full_conf_down_requires_declassify {src dst : FullLabel}
    (hdrop : bitSubset src.conf dst.conf = false) (step : FullFlowStep src dst) :
    step.kind = .declassify ∧ (step.receipt?).isSome = true := by
  cases step with
  | direct h =>
    simp only [fullFlowsTo, Bool.and_eq_true] at h
    rw [hdrop] at h; cases h.1.1
  | declassify r _ _ =>
    simp [FullFlowStep.kind, FullFlowStep.receipt?]
  | endorse _ hConf _ =>
    rw [hdrop] at hConf; cases hConf
  | sanitize _ hConf _ =>
    rw [hdrop] at hConf; cases hConf

/-- Integrity NEVER silently rises: neither `.direct`, `.declassify`, nor `.sanitize`
    can elevate integrity; ONLY `.endorse` with a receipt can. -/
theorem full_integrity_up_requires_endorse {src dst : FullLabel}
    (hrise : Integrity.ge src.integrity dst.integrity = false) (step : FullFlowStep src dst) :
    step.kind = .endorse ∧ (step.receipt?).isSome = true := by
  cases step with
  | direct h =>
    simp only [fullFlowsTo, Bool.and_eq_true] at h
    rw [hrise] at h; cases h.1.2
  | declassify _ hInt _ =>
    rw [hrise] at hInt; cases hInt
  | endorse r _ _ =>
    simp [FullFlowStep.kind, FullFlowStep.receipt?]
  | sanitize _ _ hInt =>
    rw [hrise] at hInt; cases hInt

/-- Taint NEVER silently disappears: neither `.direct`, `.declassify`, nor `.endorse`
    can clear taint; ONLY `.sanitize` with a receipt can. -/
theorem full_taint_clear_requires_sanitize {src dst : FullLabel}
    (hclear : bitSubset src.taint dst.taint = false) (step : FullFlowStep src dst) :
    step.kind = .sanitize ∧ (step.receipt?).isSome = true := by
  cases step with
  | direct h =>
    simp only [fullFlowsTo, Bool.and_eq_true] at h
    rw [hclear] at h; cases h.2
  | declassify _ _ hTaint =>
    rw [hclear] at hTaint; cases hTaint
  | endorse _ _ hTaint =>
    rw [hclear] at hTaint; cases hTaint
  | sanitize r _ _ =>
    simp [FullFlowStep.kind, FullFlowStep.receipt?]

end FosLabelAlgebra
