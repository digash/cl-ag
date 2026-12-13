;;;; -*- mode: lisp -*-

(in-package #:cl-ag-fs)

(define-condition fs-error (simple-error) ()
  (:documentation "Base condition for pure-SBCL file and tool errors."))

(define-condition subprocess-forbidden (fs-error) ()
  (:documentation "Signaled when code attempts to spawn an external process."))

(define-condition protected-path-error (fs-error) ()
  (:documentation "Signaled when code attempts to access a protected path."))

(define-condition read-only-mode-error (fs-error) ()
  (:documentation "Signaled when code attempts a filesystem mutation in plan mode."))

(define-condition network-forbidden-error (fs-error) ()
  (:documentation "Signaled when code attempts a socket connection outside approved hosts."))

(define-condition eval-interrupted (fs-error) ()
  (:documentation "Signaled when an evaluation is cancelled or exceeds its timeout."))

(defvar *read-only-p* nil
  "When true, filesystem mutation operations signal READ-ONLY-MODE-ERROR.")

(defvar *bypass-guards* nil
  "Dynamic internal escape hatch used solely by the worker for its own temp files.")

(defvar *default-policy-json*
  "{\"protectedPaths\":[\"(^|/)\\\\.env(\\\\.|$)\",\"(^|/)\\\\.git(/|$)\",\"(^|/)\\\\.ssh(/|$)\",\"(^|/)\\\\.gnupg(/|$)\",\"(^|/)\\\\.aws(/|$)\",\"(^|/)\\\\.password-store(/|$)\",\"^/proc/[^/]+/(environ|mem|maps|pagemap|fd(/|$))\"]}"
  "Fallback JSON policy baked into the core when no external policy file is present.")

(defparameter *max-image-bytes* (* 20 1024 1024)
  "Maximum image file size in bytes accepted by READ-IMAGE.")

(defvar *internal-host-scanner* nil
  "Compiled cl-ppcre scanner matching approved internal hostnames.")

(defvar *protected-path-scanners* nil
  "List of compiled cl-ppcre scanners matching protected file paths.")

(defparameter *default-ignored-dirs* '(".git" "node_modules" "__pycache__")
  "Directory basenames skipped during recursive traversal unless hidden files are requested.")

(defparameter *default-max-bytes* (* 50 1024)
  "Default byte limit for read-file output.")

(defparameter *default-max-lines* 2000
  "Default line limit for read-file output.")

(defvar *lparallel-lock* (bordeaux-threads:make-lock "cl-ag-lparallel")
  "Serializes lazy creation of the lparallel worker kernel.")

(defun load-policy (&optional path)
  "Load protected-path and internal-host policy from PATH, CL_AG_POLICY_PATH, or *DEFAULT-POLICY-JSON*."
  (let* ((*bypass-guards* t)
         (source (or path (posix:getenv "CL_AG_POLICY_PATH")))
         (text (if (and source (probe-file source))
                   (uiop:read-file-string source)
                   *default-policy-json*))
         (data (json:parse text))
         (host-rx (gethash "internalHostRegex" data))
         (paths (gethash "protectedPaths" data)))
    (setf *internal-host-scanner*
          (and host-rx (re:create-scanner host-rx :case-insensitive-mode t))
          *protected-path-scanners*
          (loop for pattern across paths
                collect (re:create-scanner pattern)))
    t))

(defun ensure-policy ()
  "Initialize policy scanners lazily on first check."
  (unless *protected-path-scanners*
    (load-policy)))

(defun ipv4-loopback-p (name)
  "Return true when NAME is a dotted-decimal IPv4 literal in 127.0.0.0/8."
  (let ((parts (uiop:split-string name :separator ".")))
    (and (= (length parts) 4)
         (every (lambda (part)
                  (and (plusp (length part))
                       (<= (length part) 3)
                       (every #'digit-char-p part)
                       (let ((n (parse-integer part)))
                         (<= 0 n 255))))
                parts)
         (= (parse-integer (first parts)) 127))))

(defun loopback-host-p (host)
  "Return true when HOST names a loopback host (localhost, ::1, or 127.0.0.0/8)."
  (let ((name (string-right-trim '(#\.) (string-downcase (or host "")))))
    (or (string= name "localhost")
        (string= name "::1")
        (string= name "[::1]")
        (ipv4-loopback-p name))))

(defun internal-host-p (host)
  "Return true when HOST is loopback or matches the approved internal host policy."
  (ensure-policy)
  (let ((name (string-right-trim '(#\.) (string-downcase (or host "")))))
    (or (loopback-host-p name)
        (and *internal-host-scanner* (not (null (re:scan *internal-host-scanner* name)))))))

(defun cwd ()
  "Return the current working directory as a string."
  (posix:getcwd))

(defun normalize-components (path)
  "Resolve . and .. segments lexically in absolute POSIX PATH."
  (let ((stack nil))
    (dolist (part (uiop:split-string path :separator "/"))
      (cond ((or (zerop (length part)) (string= part ".")))
            ((string= part "..") (pop stack))
            (t (push part stack))))
    (if stack
        (format nil "/~{~a~^/~}" (nreverse stack))
        "/")))

(defun resolve-path (path &optional base-dir)
  "Normalize PATH against BASE-DIR (or CWD), stripping a leading @ and expanding ~."
  (let* ((raw (etypecase path
                (pathname (namestring path))
                (string path)))
         (clean (if (and (plusp (length raw)) (char= (char raw 0) #\@))
                    (subseq raw 1)
                    raw))
         (home (or (posix:getenv "HOME")
                   (string-right-trim '(#\/) (namestring (user-homedir-pathname)))))
         (base (if (and (stringp base-dir) (plusp (length base-dir)))
                   (resolve-path base-dir)
                   (cwd)))
         (expanded (cond ((string= clean "~") home)
                         ((uiop:string-prefix-p "~/" clean)
                          (concatenate 'string home (subseq clean 1)))
                         ((and (plusp (length clean)) (char= (char clean 0) #\/))
                          clean)
                         (t (concatenate 'string base "/" clean)))))
    (normalize-components expanded)))

(defun realpath-resolve (path &optional base-dir)
  "Resolve symlinks in PATH against BASE-DIR (or CWD), handling non-existent suffixes and dangling links."
  (let ((*bypass-guards* t)
        (queue (remove-if (lambda (p) (or (zerop (length p)) (string= p ".")))
                          (uiop:split-string (resolve-path path base-dir) :separator "/")))
        (resolved nil)
        (hops 0))
    (loop while queue
          for part = (pop queue)
          do (cond
               ((string= part "..")
                (pop resolved))
               (t
                (let* ((candidate (if resolved
                                      (format nil "/~{~a~^/~}/~a" (reverse resolved) part)
                                      (format nil "/~a" part)))
                       (st (handler-case (posix:lstat candidate)
                             (posix:syscall-error () nil))))
                  (if (and st (posix:s-islnk (posix:stat-mode st)) (< hops 40))
                      (let ((target (handler-case (posix:readlink candidate)
                                      (posix:syscall-error () nil))))
                        (if (stringp target)
                            (progn
                              (incf hops)
                              (let ((tparts (remove-if (lambda (p) (or (zerop (length p)) (string= p ".")))
                                                       (uiop:split-string target :separator "/"))))
                                (when (and (plusp (length target)) (char= (char target 0) #\/))
                                  (setf resolved nil))
                                (setf queue (nconc tparts queue))))
                            (push part resolved)))
                      (push part resolved))))))
    (if resolved
        (format nil "/~{~a~^/~}" (nreverse resolved))
        "/")))

(defun protected-path-p (path &optional base-dir)
  "Return true when PATH or its symlink-resolved target matches any protected path rule."
  (ensure-policy)
  (let* ((lexical (resolve-path path base-dir))
         (real (realpath-resolve lexical)))
    (not (null (or (some (lambda (scanner) (re:scan scanner lexical)) *protected-path-scanners*)
                   (and (not (string= real lexical))
                        (some (lambda (scanner) (re:scan scanner real)) *protected-path-scanners*)))))))

(defun check-path (path)
  "Resolve PATH and signal PROTECTED-PATH-ERROR when PATH or its realpath target is protected."
  (let ((resolved (resolve-path path)))
    (unless *bypass-guards*
      (when (protected-path-p resolved)
        (error 'protected-path-error
               :format-control "Access denied: ~a is a protected path."
               :format-arguments (list resolved))))
    resolved))

(defun check-writable (path)
  "Validate PATH for write access, enforcing both protected-path and read-only rules."
  (let ((resolved (check-path path)))
    (when (and *read-only-p* (not *bypass-guards*))
      (error 'read-only-mode-error
             :format-control "Plan mode is active (read-only); cannot modify ~a."
             :format-arguments (list resolved)))
    resolved))

(defun cd (dir)
  "Change the current working directory to DIR and return the new CWD."
  (let ((resolved (check-path dir)))
    (posix:chdir resolved)
    (setf *default-pathname-defaults* (pathname (concatenate 'string resolved "/")))
    (cwd)))

(defun env (&optional name)
  "Return environment variable NAME, or an alist of all environment variables when omitted."
  (if name
      (posix:getenv name)
      (mapcar (lambda (entry)
                (let ((pos (position #\= entry)))
                  (if pos
                      (cons (subseq entry 0 pos) (subseq entry (1+ pos)))
                      (cons entry ""))))
              (sb-ext:posix-environ))))

(defun setenv (name value)
  "Set environment variable NAME to VALUE (or unset when VALUE is NIL)."
  (if value
      (posix:setenv name (princ-to-string value) 1)
      (posix:unsetenv name))
  value)

(defun mode-type (mode)
  "Return the keyword file type encoded in POSIX stat MODE."
  (cond ((posix:s-isdir mode) :dir)
        ((posix:s-isreg mode) :file)
        ((posix:s-islnk mode) :link)
        ((posix:s-ischr mode) :char)
        ((posix:s-isblk mode) :block)
        ((posix:s-isfifo mode) :fifo)
        ((posix:s-issock mode) :socket)
        (t :other)))

(defun stat (path &key follow)
  "Return a plist of POSIX stat metadata for PATH (lstat unless FOLLOW is true)."
  (let* ((resolved (check-path path))
         (st (if follow (posix:stat resolved) (posix:lstat resolved)))
         (mode (posix:stat-mode st))
         (type (mode-type mode)))
    (list :path resolved
          :type type
          :size (posix:stat-size st)
          :mode (logand mode #o7777)
          :mtime (posix:stat-mtime st)
          :uid (posix:stat-uid st)
          :gid (posix:stat-gid st)
          :target (when (eq type :link) (posix:readlink resolved)))))

(defun ensure-parent-dirs (resolved)
  "Create missing parent directories of RESOLVED using POSIX mkdir."
  (let ((slash (position #\/ resolved :from-end t)))
    (when (and slash (plusp slash))
      (let ((parent (subseq resolved 0 slash)))
        (unless (ignore-errors (posix:stat parent))
          (ensure-parent-dirs parent)
          (handler-case (posix:mkdir parent #o755)
            (posix:syscall-error (e)
              (unless (= (posix:syscall-errno e) posix:eexist)
                (error e)))))))))

(defun mkdir (path &key (parents t) (mode #o755))
  "Create directory PATH (and parents when PARENTS is true) with POSIX MODE."
  (let ((resolved (check-writable path)))
    (when parents (ensure-parent-dirs resolved))
    (handler-case (posix:mkdir resolved mode)
      (posix:syscall-error (e)
        (unless (and parents (= (posix:syscall-errno e) posix:eexist))
          (error e))))
    resolved))

(defun dir-entries (resolved)
  "Return sorted entry names in directory RESOLVED via POSIX opendir/readdir,
excluding . and .. ."
  (let ((handle (posix:opendir resolved))
        (names nil))
    (unwind-protect
         (loop for entry = (posix:readdir handle)
               until (sb-alien:null-alien entry)
               for name = (posix:dirent-name entry)
               unless (or (string= name ".") (string= name ".."))
                 do (push name names))
      (posix:closedir handle))
    (sort names #'string<)))

(defun split-optional-path (args &optional (default "."))
  "Split an optional leading non-keyword path from keyword ARGS."
  (if (and args (not (keywordp (first args))))
      (values (first args) (rest args))
      (values default args)))

(defun ls (&rest args)
  "List entries in optional DIR (default \".\") via POSIX opendir/readdir.
Accepts :all and :long keyword arguments."
  (multiple-value-bind (dir keys) (split-optional-path args)
    (destructuring-bind (&key all long) keys
      (let* ((resolved (check-path dir))
             (names (remove-if (lambda (name)
                                 (and (not all) (plusp (length name))
                                      (char= (char name 0) #\.)))
                               (dir-entries resolved))))
        (if long
            (mapcar (lambda (name)
                      (let* ((full (if (string= resolved "/")
                                       (concatenate 'string "/" name)
                                       (concatenate 'string resolved "/" name)))
                             (info (stat full)))
                        (list* :name name info)))
                    names)
            names)))))

(defun glob-to-regex (glob)
  "Convert a shell glob pattern (*, ?, []) into a cl-ppcre regex string."
  (with-output-to-string (out)
    (write-char #\^ out)
    (loop for i below (length glob)
          for c = (char glob i)
          do (case c
               (#\* (write-string ".*" out))
               (#\? (write-char #\. out))
               ((#\. #\+ #\( #\) #\| #\^ #\$ #\{ #\} #\\)
                (write-char #\\ out)
                (write-char c out))
               (t (write-char c out))))
    (write-char #\$ out)))

(defun parse-gitignore-file (dir rel-prefix)
  "Read DIR/.gitignore if present and return a list of compiled ignore rule plists."
  (let ((path (if (string= dir "/") "/.gitignore" (concatenate 'string dir "/.gitignore"))))
    (when (and (not (protected-path-p path)) (probe-file path))
      (handler-case
          (with-open-file (in path :direction :input :external-format '(:utf-8 :replacement #\?))
            (loop for raw = (read-line in nil)
                  while raw
                  for line = (string-right-trim '(#\Return #\Space #\Tab) raw)
                  when (and (plusp (length line))
                            (not (char= (char line 0) #\#)))
                    collect (let* ((negated (char= (char line 0) #\!))
                                   (body (if negated (subseq line 1) line))
                                   (dir-only (and (plusp (length body))
                                                  (char= (char body (1- (length body))) #\/)))
                                   (trimmed (if dir-only (subseq body 0 (1- (length body))) body))
                                   (anchored (and (plusp (length trimmed))
                                                  (char= (char trimmed 0) #\/)))
                                   (pattern (if anchored (subseq trimmed 1) trimmed))
                                   (has-slash (not (null (position #\/ pattern))))
                                   (rx (glob-to-regex pattern)))
                              (list :negated negated
                                    :dir-only dir-only
                                    :anchored (or anchored has-slash)
                                    :prefix rel-prefix
                                    :scanner (re:create-scanner rx)))))
        (error () nil)))))

(defun gitignore-ignored-p (rules name rel is-dir-p)
  "Return true when entry NAME (with relative path REL and IS-DIR-P) is ignored by RULES."
  (let ((ignored nil))
    (dolist (rule rules ignored)
      (when (or (not (getf rule :dir-only)) is-dir-p)
        (let* ((prefix (getf rule :prefix))
               (sub-rel (cond
                          ((zerop (length prefix)) rel)
                          ((uiop:string-prefix-p (concatenate 'string prefix "/") rel)
                           (subseq rel (1+ (length prefix))))
                          (t nil)))
               (candidate (if (getf rule :anchored) sub-rel name)))
          (when (and candidate (re:scan (getf rule :scanner) candidate))
            (setf ignored (not (getf rule :negated)))))))))

(defun walk-directory (root fn &key hidden max-depth (ignore *default-ignored-dirs*) (respect-gitignore t))
  "Invoke FN with (FULL-PATH REL-PATH TYPE) for entries under ROOT via POSIX opendir."
  (let ((base (check-path root)))
    (labels ((descend (dir rel depth rules)
               (when (and max-depth (> depth max-depth))
                 (return-from descend))
               (let* ((local-rules (when respect-gitignore (parse-gitignore-file dir rel)))
                      (active-rules (if local-rules (append rules local-rules) rules))
                      (entries (handler-case (dir-entries dir)
                                 (posix:syscall-error () nil))))
                 (dolist (name entries)
                   (let* ((dotp (and (plusp (length name)) (char= (char name 0) #\.)))
                          (skip (or (and (not hidden) dotp)
                                    (and ignore (member name ignore :test #'string=)))))
                     (unless skip
                       (let* ((full (if (string= dir "/")
                                        (concatenate 'string "/" name)
                                        (concatenate 'string dir "/" name)))
                              (child-rel (if (zerop (length rel))
                                             name
                                             (concatenate 'string rel "/" name)))
                              (st (unless (protected-path-p full)
                                    (handler-case (posix:lstat full)
                                      (posix:syscall-error () nil)))))
                         (when st
                           (let ((type (mode-type (posix:stat-mode st))))
                             (unless (and respect-gitignore
                                          active-rules
                                          (gitignore-ignored-p active-rules name child-rel (eq type :dir)))
                               (funcall fn full child-rel type)
                               (when (eq type :dir)
                                 (descend full child-rel (1+ depth) active-rules))))))))))))
      (descend base "" 0 nil))))

(defun find-files (&rest args)
  "Find paths under optional ROOT (default \".\") matching :name glob, :regex,
:type (:file/:dir/:link), :hidden, :max-depth, :limit, and :ignore."
  (multiple-value-bind (root keys) (split-optional-path args)
    (destructuring-bind (&key name regex type hidden max-depth (limit 500)
                              (ignore *default-ignored-dirs*))
        keys
      (let ((name-re (and name (re:create-scanner (glob-to-regex name))))
            (path-re (and regex (re:create-scanner regex)))
            (results nil)
            (count 0))
        (block done
          (walk-directory
           root
           (lambda (full rel kind)
             (declare (ignore full))
             (when (and (or (null type) (eq kind type))
                        (or (null name-re)
                            (let ((slash (position #\/ rel :from-end t)))
                              (re:scan name-re (if slash (subseq rel (1+ slash)) rel))))
                        (or (null path-re) (re:scan path-re rel)))
               (push rel results)
               (incf count)
               (when (and limit (>= count limit))
                 (return-from done))))
           :hidden hidden :max-depth max-depth :ignore ignore))
        (nreverse results)))))

(defun cpu-count ()
  "Return the number of online CPUs from /proc/cpuinfo, defaulting to 4."
  (let ((*bypass-guards* t))
    (or (ignore-errors
          (with-open-file (in "/proc/cpuinfo" :direction :input)
            (let ((n (loop for line = (read-line in nil)
                           while line
                           count (uiop:string-prefix-p "processor" line))))
              (when (plusp n) n))))
        4)))

(defun ensure-lparallel-kernel ()
  "Lazily start the lparallel worker kernel sized to online CPUs."
  (unless lp:*kernel*
    (bordeaux-threads:with-lock-held (*lparallel-lock*)
      (unless lp:*kernel*
        (setf lp:*kernel* (lp:make-kernel (max 2 (min 8 (cpu-count))) :name "cl-ag-lparallel-worker"))))))

(defun scan-file-lines (full display scanner context max-matches)
  "Scan text file FULL in one open() with compiled SCANNER, skipping files with a NUL byte in the first 8 KB."
  (handler-case
      (with-open-file (in full :direction :input :external-format '(:utf-8 :replacement #\?))
        (if (or (null context) (zerop context))
            (loop with checked = 0
                  for line = (read-line in nil)
                  for num from 1
                  while line
                  do (when (< checked 8192)
                       (when (find #\Nul line)
                         (return-from scan-file-lines nil))
                       (incf checked (1+ (length line))))
                  when (re:scan scanner line)
                    collect (format nil "~a:~d:~a" display num line) into hits
                    and count t into found
                  when (and max-matches (>= found max-matches))
                    do (return hits)
                  finally (return hits))
            (let ((checked 0)
                  (line-list nil))
              (loop for line = (read-line in nil)
                    while line
                    do (when (< checked 8192)
                         (when (find #\Nul line)
                           (return-from scan-file-lines nil))
                         (incf checked (1+ (length line))))
                       (push line line-list))
              (let* ((lines (coerce (nreverse line-list) 'simple-vector))
                     (total (length lines))
                     (emitted (make-hash-table :test #'eql))
                     (hits nil)
                     (found 0))
                (dotimes (i total)
                  (when (re:scan scanner (aref lines i))
                    (incf found)
                    (loop for j from (max 0 (- i context)) to (min (1- total) (+ i context))
                          unless (gethash j emitted)
                            do (setf (gethash j emitted) t)
                               (push (format nil "~a~c~d~c~a"
                                             display (if (= j i) #\: #\-)
                                             (1+ j) (if (= j i) #\: #\-)
                                             (aref lines j))
                                     hits))
                    (when (and max-matches (>= found max-matches))
                      (return))))
                (nreverse hits)))))
    (error () nil)))

(defun grep (pattern &rest args)
  "Search optional PATH (default \".\") for PATTERN using compiled cl-ppcre,
skipping binary and .gitignore'd files, stopping early once LIMIT matches are found.
Accepts :glob, :fixed, :ignore-case, :context, :limit, :hidden, and :respect-gitignore."
  (multiple-value-bind (path keys) (split-optional-path args)
    (destructuring-bind (&key glob fixed ignore-case (context 0) (limit 200) hidden (respect-gitignore t)) keys
      (let* ((resolved (check-path path))
             (rx (if fixed (re:quote-meta-chars pattern) pattern))
             (scanner (re:create-scanner rx :case-insensitive-mode ignore-case))
             (st (posix:lstat resolved))
             (targets nil))
        (if (posix:s-isdir (posix:stat-mode st))
            (let ((glob-re (and glob (re:create-scanner (glob-to-regex glob)))))
              (walk-directory
               resolved
               (lambda (full rel kind)
                 (when (and (eq kind :file)
                            (or (null glob-re)
                                (let ((slash (position #\/ rel :from-end t)))
                                  (re:scan glob-re (if slash (subseq rel (1+ slash)) rel)))))
                   (push (cons full rel) targets)))
               :hidden hidden :respect-gitignore respect-gitignore)
              (setf targets (nreverse targets)))
            (setf targets (list (cons resolved (file-namestring resolved)))))
        (let ((matches
                (if (> (length targets) 16)
                    (progn
                      (ensure-lparallel-kernel)
                      (loop with acc = nil
                            with count = 0
                            with remaining = targets
                            while remaining
                            do (let* ((batch (loop repeat 16 while remaining collect (pop remaining)))
                                      (per-file-cap (when limit (max 1 (- limit count))))
                                      (batch-hits
                                        (lp:pmapcan
                                         (lambda (pair)
                                           (scan-file-lines (car pair) (cdr pair) scanner context per-file-cap))
                                         batch)))
                                 (dolist (h batch-hits)
                                   (push h acc)
                                   (incf count)
                                   (when (and limit (>= count limit))
                                     (return))))
                            when (and limit (>= count limit))
                              do (return (nreverse acc))
                            finally (return (nreverse acc))))
                    (loop with acc = nil
                          with count = 0
                          for (full . rel) in targets
                          for hits = (scan-file-lines full rel scanner context
                                                      (when limit (- limit count)))
                          do (dolist (h hits) (push h acc) (incf count))
                          when (and limit (>= count limit))
                            do (return (nreverse acc))
                          finally (return (nreverse acc))))))
          (if (and limit (> (length matches) limit))
              (subseq matches 0 limit)
              matches))))))

(defun utf8-byte-length (text)
  "Return the UTF-8 encoded byte length of string TEXT."
  (loop for char across text
        for code = (char-code char)
        sum (cond ((< code #x80) 1)
                  ((< code #x800) 2)
                  ((< code #x10000) 3)
                  (t 4))))

(defun read-file (path &key (offset 1) (limit *default-max-lines*) numbers)
  "Stream lines from PATH starting at 1-indexed OFFSET up to LIMIT lines or 50 KB of UTF-8.
Returns raw text by default (composable with parsers); pass :numbers t for 1-indexed prefixes."
  (let* ((resolved (check-path path))
         (start (max 1 (or offset 1)))
         (max-lines (max 1 (or limit *default-max-lines*))))
    (with-open-file (in resolved :direction :input :external-format :utf-8)
      (loop repeat (1- start) while (read-line in nil))
      (let ((out (make-string-output-stream))
            (bytes 0)
            (shown 0)
            (last-line (1- start))
            (more nil))
        (loop
          (multiple-value-bind (line missing-newline-p) (read-line in nil)
            (unless line (return))
            (let* ((line-num (+ start shown))
                   (suffix (if missing-newline-p "" (string #\Newline)))
                   (formatted (if numbers
                                  (format nil "~d: ~a~a" line-num line suffix)
                                  (concatenate 'string line suffix)))
                   (len (utf8-byte-length formatted)))
              (when (or (>= shown max-lines)
                        (and (plusp shown) (> (+ bytes len) *default-max-bytes*)))
                (setf more t)
                (return))
              (write-string formatted out)
              (incf bytes len)
              (incf shown)
              (setf last-line line-num))))
        (when more
          (format out "~%[Truncated after line ~d. Pass :offset ~d to continue.]~%"
                  last-line (1+ last-line)))
        (get-output-stream-string out)))))

(defun detect-image-mime (octets)
  "Identify PNG, JPEG, GIF, or WebP from OCTETS magic bytes, or return NIL."
  (let ((n (length octets)))
    (cond ((and (>= n 8)
                (= (aref octets 0) #x89) (= (aref octets 1) #x50)
                (= (aref octets 2) #x4E) (= (aref octets 3) #x47))
           "image/png")
          ((and (>= n 3)
                (= (aref octets 0) #xFF) (= (aref octets 1) #xD8)
                (= (aref octets 2) #xFF))
           "image/jpeg")
          ((and (>= n 6)
                (= (aref octets 0) #x47) (= (aref octets 1) #x49)
                (= (aref octets 2) #x46) (= (aref octets 3) #x38))
           "image/gif")
          ((and (>= n 12)
                (= (aref octets 0) #x52) (= (aref octets 1) #x49)
                (= (aref octets 2) #x46) (= (aref octets 3) #x46)
                (= (aref octets 8) #x57) (= (aref octets 9) #x45)
                (= (aref octets 10) #x42) (= (aref octets 11) #x50))
           "image/webp"))))

(defun read-image (path)
  "Read image file PATH up to *MAX-IMAGE-BYTES* and return a tagged base64 plist for image tool results."
  (let* ((resolved (check-path path))
         (octets (with-open-file (in resolved :direction :input :element-type '(unsigned-byte 8))
                   (let ((size (file-length in)))
                     (when (and (integerp size) (> size *max-image-bytes*))
                       (error 'fs-error
                              :format-control "Image file ~a (~d bytes) exceeds ~d byte limit."
                              :format-arguments (list resolved size *max-image-bytes*)))
                     (let ((buf (make-array size :element-type '(unsigned-byte 8))))
                       (read-sequence buf in)
                       buf))))
         (mime (or (detect-image-mime octets)
                   (error 'fs-error :format-control "Unsupported or non-image file: ~a"
                                    :format-arguments (list resolved)))))
    (list :image :mime-type mime
                 :data (b64:usb8-array-to-base64-string octets)
                 :bytes (length octets)
                 :path resolved)))

(defun atomic-write-string (resolved content)
  "Write CONTENT to RESOLVED, preserving symlinks, hard links, and existing permission bits.
Writes through symlinks to their realpath target; uses in-place supersede for hard-linked
files and exclusive sibling temp-file rename otherwise."
  (let* ((lst (handler-case (posix:lstat resolved)
                (posix:syscall-error (condition)
                  (unless (= (posix:syscall-errno condition) posix:enoent)
                    (error condition)))))
         (target (if (and lst (posix:s-islnk (posix:stat-mode lst)))
                     (check-writable (realpath-resolve resolved))
                     resolved))
         (st (handler-case (posix:stat target)
               (posix:syscall-error (condition)
                 (unless (= (posix:syscall-errno condition) posix:enoent)
                   (error condition))))))
    (ensure-parent-dirs target)
    (if (and st (> (posix:stat-nlink st) 1))
        (with-open-file (out target :direction :output :if-exists :supersede
                                    :external-format :utf-8)
          (write-string content out))
        (let ((mode (when st (logand #o7777 (posix:stat-mode st))))
              (tmp (format nil "~a.cl-ag-tmp-~d-~d" target (posix:getpid) (get-internal-real-time)))
              (created nil))
          (unwind-protect
               (progn
                 (with-open-file (out tmp :direction :output :if-exists :error
                                          :external-format :utf-8)
                   (setf created t)
                   (when mode (posix:fchmod (sb-sys:fd-stream-fd out) mode))
                   (write-string content out))
                 (posix:rename tmp target)
                 (setf created nil))
            (when created
              (ignore-errors (posix:unlink tmp))))))
    target))

(defun write-file (path content)
  "Atomically write UTF-8 string CONTENT to PATH, creating parent directories."
  (let ((resolved (check-writable path)))
    (atomic-write-string resolved content)
    (list :written resolved :bytes (length content))))

(defun split-lines-list (text)
  "Split TEXT into a list of lines for diff generation."
  (if (zerop (length text))
      nil
      (uiop:split-string text :separator '(#\Newline))))

(defun diff-strings (original modified)
  "Return a unified diff string comparing ORIGINAL and MODIFIED."
  (if (string= original modified)
      ""
      (let ((d (diff:generate-seq-diff 'diff:unified-diff
                                       (split-lines-list original)
                                       (split-lines-list modified))))
        (with-output-to-string (s)
          (diff:render-diff d s)))))

(defun diff-files (path-a path-b)
  "Return a unified diff string comparing files PATH-A and PATH-B."
  (let ((a (check-path path-a))
        (b (check-path path-b)))
    (diff-strings (uiop:read-file-string a) (uiop:read-file-string b))))

(defun validate-edit-strings (old new)
  "Require a nonempty OLD string and a NEW string before attempting an edit."
  (unless (and (stringp old) (plusp (length old)) (stringp new))
    (error 'fs-error
           :format-control "Edits require a nonempty OLD string and a NEW string; edit-file* takes dotted pairs: ((OLD . NEW) ...).")))

(defun edit-target-not-found (path)
  "Signal an exact-match failure with guidance on Lisp newline syntax."
  (error 'fs-error
         :format-control "Edit target not found in ~a. Re-read the file and match an exact substring. For newlines use literal line breaks or (format nil \"before~~%after\"); backslash-n is not a Common Lisp newline escape."
         :format-arguments (list path)))

(defun edit-file* (path edits)
  "Apply disjoint exact (OLD . NEW) replacements in EDITS to PATH atomically,
returning a plist with :diff and :path."
  (let* ((resolved (check-writable path))
         (original (uiop:read-file-string resolved))
         (located
           (loop for pair in edits
                 for old = (car pair)
                 for new = (cdr pair)
                 for pos = (progn (validate-edit-strings old new)
                                  (search old original))
                 do (unless pos (edit-target-not-found resolved))
                    (when (search old original :start2 (1+ pos))
                      (error 'fs-error :format-control "Edit target matches multiple locations in ~a."
                                       :format-arguments (list resolved)))
                 collect (list pos (+ pos (length old)) new))))
    (setf located (sort located #'< :key #'first))
    (loop for (a b) on located
          while b
          when (> (second a) (first b))
            do (error 'fs-error :format-control "Overlapping edits in ~a."
                                :format-arguments (list resolved)))
    (let ((modified
            (with-output-to-string (out)
              (let ((cursor 0))
                (dolist (item located)
                  (write-string original out :start cursor :end (first item))
                  (write-string (third item) out)
                  (setf cursor (second item)))
                (write-string original out :start cursor)))))
      (atomic-write-string resolved modified)
      (list :diff (diff-strings original modified) :path resolved :edits (length located)))))

(defun edit-file (path old new &key all)
  "Replace OLD with NEW in PATH atomically, returning a unified diff plist.
OLD must be nonempty and, unless ALL is true, match uniquely."
  (validate-edit-strings old new)
  (if (not all)
      (edit-file* path (list (cons old new)))
      (let* ((resolved (check-writable path))
             (original (uiop:read-file-string resolved))
             (count 0)
             (modified
               (with-output-to-string (out)
                 (let ((cursor 0)
                       (step (length old)))
                   (loop for pos = (search old original :start2 cursor)
                         while pos
                         do (write-string original out :start cursor :end pos)
                            (write-string new out)
                            (incf count)
                            (setf cursor (+ pos step)))
                   (write-string original out :start cursor)))))
        (when (zerop count) (edit-target-not-found resolved))
        (atomic-write-string resolved modified)
        (list :diff (diff-strings original modified) :path resolved :edits count))))

(defun cp (src dst)
  "Copy regular file SRC to DST using raw octet blocks."
  (let ((from (check-path src))
        (to (check-writable dst)))
    (ensure-parent-dirs to)
    (with-open-file (in from :direction :input :element-type '(unsigned-byte 8))
      (with-open-file (out to :direction :output :if-exists :supersede
                              :element-type '(unsigned-byte 8))
        (let ((buf (make-array 65536 :element-type '(unsigned-byte 8))))
          (loop for n = (read-sequence buf in)
                while (plusp n)
                do (write-sequence buf out :end n)))))
    to))

(defun mv (src dst)
  "Rename SRC to DST via POSIX rename."
  (let ((from (check-writable src))
        (to (check-writable dst)))
    (ensure-parent-dirs to)
    (posix:rename from to)
    to))

(defun rm (path &key recursive)
  "Remove file or directory PATH via POSIX unlink/rmdir (recursively when RECURSIVE is true)."
  (let* ((resolved (check-writable path))
         (st (posix:lstat resolved)))
    (if (posix:s-isdir (posix:stat-mode st))
        (progn
          (when recursive
            (dolist (name (dir-entries resolved))
              (rm (concatenate 'string resolved "/" name) :recursive t)))
          (posix:rmdir resolved))
        (posix:unlink resolved))
    resolved))

(defun read-proc-string (path)
  "Read /proc file PATH safely, returning NIL if the entry disappeared."
  (let ((*bypass-guards* t))
    (handler-case (uiop:read-file-string path)
      (error () nil))))

(defun ps ()
  "Return a list of process plists parsed directly from Linux /proc."
  (let* ((*bypass-guards* t)
         (pids (sort (loop for name in (dir-entries "/proc")
                           when (and (plusp (length name)) (every #'digit-char-p name))
                             collect (parse-integer name))
                     #'<)))
    (loop for pid in pids
          for stat-text = (read-proc-string (format nil "/proc/~d/stat" pid))
          when stat-text
            collect (let* ((lpar (position #\( stat-text))
                           (rpar (position #\) stat-text :from-end t))
                           (comm (and lpar rpar (subseq stat-text (1+ lpar) rpar)))
                           (rest-fields (and rpar (uiop:split-string (subseq stat-text (+ rpar 2))
                                                                     :separator " ")))
                           (cmd-raw (read-proc-string (format nil "/proc/~d/cmdline" pid)))
                           (cmd (and cmd-raw
                                     (string-right-trim '(#\Space)
                                                        (substitute #\Space #\Nul cmd-raw)))))
                      (list :pid pid
                            :ppid (and (second rest-fields) (parse-integer (second rest-fields) :junk-allowed t))
                            :state (first rest-fields)
                            :comm comm
                            :cmd (if (and cmd (plusp (length cmd))) cmd comm))))))

(defun meminfo ()
  "Return an alist of key/value lines from Linux /proc/meminfo."
  (let ((text (read-proc-string "/proc/meminfo")))
    (when text
      (loop for line in (uiop:split-string text :separator '(#\Newline))
            for colon = (position #\: line)
            when colon
              collect (cons (subseq line 0 colon)
                            (string-trim '(#\Space #\Tab) (subseq line (1+ colon))))))))

(defun mounts ()
  "Return a list of mount plists parsed from Linux /proc/mounts."
  (let ((text (read-proc-string "/proc/mounts")))
    (when text
      (loop for line in (uiop:split-string text :separator '(#\Newline))
            for parts = (uiop:split-string line :separator " ")
            when (>= (length parts) 4)
              collect (list :device (first parts)
                            :mount (second parts)
                            :fs (third parts)
                            :options (fourth parts))))))

(defun uname ()
  "Return Linux kernel, host, and machine information from /proc and SBCL."
  (list :sysname (software-type)
        :nodename (machine-instance)
        :machine (machine-type)
        :version (string-trim '(#\Newline #\Space) (or (read-proc-string "/proc/version") ""))
        :lisp (lisp-implementation-type)
        :lisp-version (lisp-implementation-version)))
