#!/bin/bash
set -eu
tmp=$(mktemp -d)
trap 'rm -f "$tmp/Test.lean"; rmdir "$tmp"' EXIT
lean --version
cat >"$tmp/Test.lean" <<'LEAN'
import Lean
namespace Example
/-- hello -/
@[reducible] private def x := 1
protected def y := 2
noncomputable def z := 3
partial def loop (n : Nat) : Nat := loop n
/-- #eval is text -/
@[simp] theorem t : Example.y = 2 := by rfl
#print z
#print axioms t
end Example
LEAN
lean --run Guard.lean "$tmp/Test.lean" Lean
lean "$tmp/Test.lean"
echo 'positive accepted'
for source in '/-- doc -/ unsafe def f := 1' '/-- doc -/ @[extern "x"] def f := 1' '@[simp, inline] def f := 1' '#eval IO.Process.spawn { cmd := "sh" }' '#exit' 'run_cmd pure ()' 'run_elab pure ()' 'run_meta pure ()' 'initialize x : Nat ← pure 1' 'builtin_initialize x : Nat ← pure 1' 'unsafe def f := 1' '@[implemented_by x] def f := 1' '@[extern "x"] def f := 1' '@[init x] def f := 1' 'syntax "hi" : term' 'macro "hi" : term => `(1)' 'macro_rules | `(hi) => `(1)' 'elab "hi" : term => pure default' 'elab_rules : term | `(hi) => pure default' 'declare_syntax_cat hi' 'elab "hi" : tactic => pure ()' '#check Nat' 'import Other' 'set_option autoImplicit false' 'theorem x : True := by run_tac pure ()'; do
  echo "$source" > "$tmp/Test.lean"
  echo "checking $source"
  if reason=$(lean --run Guard.lean "$tmp/Test.lean" Lean 2>&1); then
    echo 'unexpected acceptance'
    exit 1
  fi
  echo "$reason"
  grep -q 'uncaught exception: .*denied' <<<"$reason"
done
