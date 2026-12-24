import Lean
open Lean Parser

partial def tokens (s : Syntax) : Array String :=
  if s.getKind == `Lean.Parser.Command.docComment || s.getKind == `Lean.Parser.Command.moduledoc then #[] else
  match s with
  | .node _ _ xs => xs.flatMap tokens
  | .atom _ a => #[a]
  | .ident _ _ id _ => #[id.toString]
  | .missing => #["<missing>"]

partial def checkCommand (cmd : Syntax) : IO Unit := do
    let k := cmd.getKind.toString
    let ts := tokens cmd
    let nsPrefix := "Lean.Parser.Command."
    if k == nsPrefix ++ "in" then
      unless cmd.getNumArgs == 3 && cmd[0].getKind.toString == nsPrefix ++ "set_option" do
        throw (IO.userError "unsupported scoped command")
      checkCommand cmd[0]
      checkCommand cmd[2]
      return
    else if k == nsPrefix ++ "declaration" then
      let decl := cmd[1].getKind.toString
      unless ["definition", "theorem", "lemma", "abbrev", "instance", "structure", "inductive"].any
          (fun d => decl == nsPrefix ++ d) do
        throw (IO.userError s!"declaration denied {decl}")
      for slot in cmd[0].getArgs do
        for m in slot.getArgs do
          let kind := m.getKind.toString
          if kind == "Lean.Parser.Term.attributes" then
            unless (tokens m).all (fun t => ["@[", "simp", "reducible", ",", "]"].contains t) do
              throw (IO.userError s!"attribute denied {tokens m}")
          else unless ["docComment", "private", "protected", "noncomputable", "partial"].any (fun d => kind == nsPrefix ++ d) do
            throw (IO.userError s!"modifier denied {kind}")
    else if ["print", "printSig", "printAxioms", "printEqns", "printTacTags"].any
        (fun d => k == nsPrefix ++ d) then
      return
    else if k == nsPrefix ++ "set_option" then
      unless ts.size == 3 && (ts[1]? == some "maxHeartbeats" || ts[1]? == some "maxRecDepth") && ts[2]!.toNat?.isSome do
        throw (IO.userError "option denied")
    else unless ["namespace", "section", "end", "open", "variable", "moduledoc", "eoi"].any (fun d => k == nsPrefix ++ d) do
      throw (IO.userError s!"command denied {k}")
    for t in ts do
      if ["unsafe", "run_cmd", "run_meta", "run_elab", "initialize",
          "builtin_initialize", "implemented_by", "extern", "init", "elab", "macro",
          "syntax", "macro_rules", "elab_rules", "declare_syntax_cat", "run_tac",
          "run_elab", "native_decide", "<missing>"].contains t || t.startsWith "#" then
        throw (IO.userError s!"token denied {t}")

unsafe def main (args : List String) : IO Unit := do
  let file :: allowed := args | throw (IO.userError "expected source")
  initSearchPath (← findSysroot)
  enableInitializersExecution
  let mods : Array Import := #[{module := `Lean}] ++ allowed.toArray.map (fun s => {module := s.toName})
  let env ← importModules mods {} (loadExts := true)
  let tree ← testParseFile env file
  let header := tokens tree[0]
  for i in [0:header.size] do
    if i % 2 == 0 then
      unless header[i]! == "import" do throw (IO.userError "unsupported import syntax")
    else
      unless allowed.contains header[i]! do throw (IO.userError s!"import denied {header[i]!}")
  for cmd in tree[1].getArgs do checkCommand cmd
