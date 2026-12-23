(policy "defaults"
 (network deny)
 (tools read_file list_dir grep apply_patch)
 (limits (memory "40G") (pids 256) (disk "5G") (cmd-timeout 900)
         (run-timeout 43200) (max-refusals 50)))
