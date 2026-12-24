; Replace paths and SHA-256 placeholders with trusted local values.
(policy "proof"
 (include "base.lisp")
 (read "/opt/lean/lib/lean" "/srv/restricted/input")
 (write "/srv/restricted/work")
 (tools lean_check lake_build lean_search lean_edit)
 (imports "Lean" "Init")
 (env ("LEAN_SYSROOT" "/opt/lean") ("PATH" "/opt/lean/bin") ("HOME" "/nonexistent"))
 (pins ("/srv/restricted/config/lakefile.toml" "TOML_SHA256")
       ("/srv/restricted/config/lake-manifest.json" "MANIFEST_SHA256")
       ("/srv/restricted/config/lean-toolchain" "TOOLCHAIN_SHA256"))
 (exec
   (program "/opt/lean/bin/lean" (sha256 "LEAN_SHA256")
     (argv (seq (path read ".lean"))))
   (program "/opt/lean/bin/lake" (sha256 "LAKE_SHA256")
     (argv (seq "build" (opt (target)))))))
