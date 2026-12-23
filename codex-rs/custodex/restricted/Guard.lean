import Lean
open Lean Parser

partial def tokens (s : Syntax) : Array String :=
  match s with
  | .node _ _ xs => xs.flatMap tokens
  | .atom _ a => #[a]
  | .ident _ _ id _ => #[id.toString]
  | .missing => #["<missing>"]

unsafe def main (args : List String) : IO Unit := do
  let file :: allowed := args | throw (IO.userError "expected source")
  initSearchPath (← findSysroot)
  enableInitializersExecution
  let env ← importModules #[{module := `Lean}] {} (loadExts := true)
  let tree ← testParseFile env file
  let header := tokens tree[0]
  for i in [0:header.size] do
    if i % 2 == 0 then
      unless header[i]! == "import" do throw (IO.userError "unsupported import syntax")
    else
      unless allowed.contains header[i]! do throw (IO.userError s!"import denied {header[i]!}")
  for cmd in tree[1].getArgs do
    let k := cmd.getKind.toString
    let ts := tokens cmd
    let nsPrefix := "Lean.Parser.Command."
    if k == nsPrefix ++ "declaration" then
      let decl := cmd[1].getKind.toString
      unless ["definition", "theorem", "lemma", "abbrev", "instance", "structure", "inductive"].any
          (fun d => decl == nsPrefix ++ d) do
        throw (IO.userError s!"declaration denied {decl}")
      let mods := tokens cmd[0]
      unless mods.isEmpty || (mods[0]? == some "/--" && mods.back? == some "-/") do
        throw (IO.userError s!"modifiers denied {mods}")
    else if k == nsPrefix ++ "set_option" then
      unless ts.size == 3 && ts[1]? == some "maxHeartbeats" && ts[2]!.toNat?.isSome do
        throw (IO.userError "option denied")
    else unless ["namespace", "section", "end", "open", "variable", "moduledoc", "eoi"].any (fun d => k == nsPrefix ++ d) do
      throw (IO.userError s!"command denied {k}")
    for t in ts do
      if ["unsafe", "partial", "run_cmd", "run_meta", "run_elab", "initialize",
          "builtin_initialize", "implemented_by", "extern", "init", "elab", "macro",
          "syntax", "macro_rules", "elab_rules", "declare_syntax_cat", "run_tac",
          "run_elab", "native_decide", "<missing>"].contains t || t.startsWith "#" then
        throw (IO.userError s!"token denied {t}")
