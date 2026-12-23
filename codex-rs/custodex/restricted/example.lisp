; Use canonical, nonoverlapping directories on a prepared Linux worker.
(policy "review"
 (include "base.lisp")
 (read "/srv/restricted/input")
 (write "/srv/restricted/work"))
