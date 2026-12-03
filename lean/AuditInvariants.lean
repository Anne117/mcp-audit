-- MCP audit certificate: every risky server has a mitigation. No Mathlib.
namespace Audit

structure Item where
  server : String
  action : String
  deriving DecidableEq, Repr

structure Model where
  risky : List String
  items : List Item
  deriving Repr

def covers (m : Model) (s : String) : Bool :=
  m.items.any (fun i => i.server == s)

def covered (m : Model) : Bool :=
  m.risky.all (fun s => covers m s)

def complete (i : Item) : Bool :=
  !i.action.isEmpty

def allComplete (m : Model) : Bool :=
  m.items.all complete

def check (m : Model) : Bool :=
  covered m && allComplete m

theorem covered_of_check {m : Model} (h : check m = true) : covered m = true := by
  cases hc : covered m <;> cases ha : allComplete m <;>
    simp [check, hc, ha] at h ⊢

theorem complete_of_check {m : Model} (h : check m = true) : allComplete m = true := by
  cases hc : covered m <;> cases ha : allComplete m <;>
    simp [check, hc, ha] at h ⊢

theorem check_sound {m : Model} (h : check m = true) :
    covered m = true ∧ allComplete m = true :=
  ⟨covered_of_check h, complete_of_check h⟩

end Audit
