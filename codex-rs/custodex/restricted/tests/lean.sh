#!/bin/bash
set -eu
tmp=$(mktemp -d)
trap 'rm -f "$tmp/Test.lean"; rmdir "$tmp"' EXIT
lean --version
printf 'import Lean\nnamespace Example\n/-- hello -/\ndef x := 1\ntheorem t : True := by trivial\nend Example\n' > "$tmp/Test.lean"
lean --run Guard.lean "$tmp/Test.lean" Lean
echo 'positive accepted'
for source in '#eval IO.Process.spawn { cmd := "sh" }' '#exit' 'run_cmd pure ()' 'run_elab pure ()' 'run_meta pure ()' 'initialize x : Nat ← pure 1' 'builtin_initialize x : Nat ← pure 1' 'unsafe def f := 1' '@[implemented_by x] def f := 1' '@[extern "x"] def f := 1' '@[init x] def f := 1' 'syntax "hi" : term' 'macro "hi" : term => `(1)' 'macro_rules | `(hi) => `(1)' 'elab "hi" : term => pure default' 'elab_rules : term | `(hi) => pure default' 'declare_syntax_cat hi' 'elab "hi" : tactic => pure ()' '#check Nat' 'import Other' 'set_option autoImplicit false' 'theorem x : True := by run_tac pure ()'; do
  echo "$source" > "$tmp/Test.lean"
  echo "checking $source"
  if lean --run Guard.lean "$tmp/Test.lean" Lean; then echo 'unexpected acceptance'; exit 1; fi
done
