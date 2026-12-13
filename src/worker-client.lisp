;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *worker-client* nil
  "Active WORKER-CLIENT instance managing the isolated, secret-free SBCL evaluator.")

(defvar *worker-init-lock* (bt:make-lock "cl-ag-worker-init")
  "Serializes lazy creation of worker clients.")

(defvar *closure-cache* (make-hash-table :test #'equal)
  "In-memory cache mapping /gnu/store/<item> paths to their Guix store closure lists.")

(defvar *closure-cache-lock* (bt:make-lock "cl-ag-closure-cache")
  "Serializes lookups and disk caching of Guix store closures.")

(defclass worker-client ()
  ((binary :initarg :binary :initform nil :reader worker-binary)
   (cwd :initarg :cwd :initform nil :accessor worker-cwd)
   (eval-fn :initarg :eval-fn :initform nil :reader worker-eval-fn)
   (sandbox :initarg :sandbox :initform :auto :reader worker-sandbox)
   (process :initform nil :accessor worker-process)
   (launch-dir :initform nil :accessor worker-launch-dir)
   (spec-file :initform nil :accessor worker-spec-file)
   (spill-dir :initform nil :accessor worker-spill-dir)
   (mask-dir :initform nil :accessor worker-mask-dir)
   (containerized-p :initform nil :accessor worker-containerized-p)
   (next-id :initform 1 :accessor worker-next-id)
   (read-only-p :initarg :read-only-p :initform nil :accessor worker-read-only-p)
   (lock :initform (bt:make-lock "cl-ag-worker") :reader worker-lock))
  (:documentation "Manages one isolated, secret-free SBCL REPL worker process over --stdio NDJSON,
sandboxed via `cl-ag --contain` (gushelco-style Linux namespaces over the Guix store closure)
or `guix shell --container`."))

(defun ensure-worker-client (&optional cwd)
  "Return the active *WORKER-CLIENT*, initializing one thread-safely if needed."
  (or *worker-client*
      (bt:with-lock-held (*worker-init-lock*)
        (or *worker-client*
            (setf *worker-client*
                  (make-instance 'worker-client :cwd (or cwd (fs:cwd))))))))

(defun guix-binary-available-p ()
  "Return true when guix is executable on PATH and the Guix daemon socket exists."
  (and (probe-file "/var/guix/daemon-socket/socket")
       (let ((path (or (posix:getenv "PATH") "")))
         (some (lambda (dir)
                 (and (plusp (length dir))
                      (let ((candidate (format nil "~a/guix" (string-right-trim "/" dir))))
                        (and (probe-file candidate)
                             (handler-case (progn (posix:access candidate posix:x-ok) t)
                               (posix:syscall-error () nil))))))
               (uiop:split-string path :separator '(#\:))))))

(defun store-item-for-path (path)
  "Extract the top-level /gnu/store/<item> directory containing PATH (resolving symlinks), or NIL."
  (when (and (stringp path) (plusp (length path)) (probe-file path))
    (let ((real (fs:realpath-resolve path)))
      (when (uiop:string-prefix-p "/gnu/store/" real)
        (let* ((rest (subseq real (length "/gnu/store/")))
               (slash (position #\/ rest)))
          (concatenate 'string "/gnu/store/" (if slash (subseq rest 0 slash) rest)))))))

(defun closure-cache-file (store-item)
  "Return the disk cache path ~/.cache/cl-ag/closures/<basename>.sexp for STORE-ITEM, or NIL."
  (let ((home (posix:getenv "HOME")))
    (when (and home (plusp (length home)))
      (let* ((trimmed (string-right-trim "/" store-item))
             (slash (position #\/ trimmed :from-end t))
             (base (if slash (subseq trimmed (1+ slash)) trimmed)))
        (format nil "~a/.cache/cl-ag/closures/~a.sexp" (string-right-trim "/" home) base)))))

(defun read-cached-closure (path)
  "Read a cached store-closure list from PATH if every listed store item still exists."
  (when (and path (probe-file path))
    (handler-case
        (with-open-file (in path :direction :input :external-format :utf-8)
          (with-standard-io-syntax
            (let* ((*read-eval* nil)
                   (items (read in nil nil)))
              (when (and (listp items) items (every #'stringp items) (every #'probe-file items))
                items))))
      (error () nil))))

(defun write-cached-closure (path items)
  "Persist store-closure list ITEMS to PATH atomically, ignoring cache write errors."
  (when path
    (ignore-errors
      (let ((cl-ag-fs::*bypass-guards* t))
        (fs:write-file path
                       (with-output-to-string (out)
                         (with-standard-io-syntax
                           (let ((*print-readably* t) (*print-pretty* nil))
                             (prin1 items out)
                             (terpri out)))))))))

(defun resolve-store-closure (store-item)
  "Return the Guix store closure list for STORE-ITEM via memory cache, disk cache, or `guix gc -R`."
  (when store-item
    (bt:with-lock-held (*closure-cache-lock*)
      (or (gethash store-item *closure-cache*)
          (let* ((cache-path (closure-cache-file store-item))
                 (from-disk (read-cached-closure cache-path)))
            (when from-disk
              (setf (gethash store-item *closure-cache*) from-disk)
              (return-from resolve-store-closure from-disk))
            (when (guix-binary-available-p)
              (multiple-value-bind (stdout stderr status)
                  (uiop:run-program (list "guix" "gc" "-R" store-item)
                                    :output :string :error-output :string
                                    :force-shell nil :ignore-error-status t)
                (declare (ignore stderr))
                (when (zerop status)
                  (let ((items (remove "" (uiop:split-string stdout :separator '(#\Newline #\Return))
                                       :test #'string=)))
                    (when (and items (member store-item items :test #'string=))
                      (setf (gethash store-item *closure-cache*) items)
                      (write-cached-closure cache-path items)
                      items))))))))))

(defun resolve-worker-binary-path (client)
  "Return the resolved executable path of cl-ag for CLIENT, or NIL."
  (let* ((explicit (worker-binary client))
         (self (first sb-ext:*posix-argv*))
         (from-env (posix:getenv "CL_AG_WORKER_BIN"))
         (profile (format nil "~a/.guix-home/profile/bin/cl-ag"
                          (or (posix:getenv "HOME") ""))))
    (cond
      ((and explicit (probe-file explicit)) (fs:realpath-resolve explicit))
      ((and from-env (plusp (length from-env)) (probe-file from-env)) (fs:realpath-resolve from-env))
      ((and self (search "cl-ag" self) (probe-file self)) (fs:realpath-resolve self))
      ((probe-file profile) (fs:realpath-resolve profile))
      (t nil))))

(defun worker-sandbox-mode (client)
  "Resolve the effective sandbox mode (:CONTAIN, :GUIX, or :OFF) for CLIENT."
  (let* ((env (string-downcase (string-trim '(#\Space #\Tab)
                                            (or (posix:getenv "CL_AG_WORKER_SANDBOX") ""))))
         (requested (cond
                      ((member env '("off" "0" "false" "none") :test #'string=) :off)
                      ((member env '("contain" "helper" "sbcl") :test #'string=) :contain)
                      ((member env '("guix" "shell") :test #'string=) :guix)
                      (t (worker-sandbox client)))))
    (ecase requested
      (:off :off)
      (:contain :contain)
      (:guix :guix)
      (:auto
       (let* ((bin (resolve-worker-binary-path client))
              (store-item (and bin (store-item-for-path bin))))
         (cond
           ((and store-item (resolve-store-closure store-item)) :contain)
           ((and (null (worker-binary client)) (guix-binary-available-p)) :guix)
           (t :off)))))))

(defun path-ancestor-or-equal-p (ancestor target)
  "Return true when normalized POSIX directory ANCESTOR equals or contains TARGET."
  (let ((a (string-right-trim "/" ancestor))
        (b (string-right-trim "/" target)))
    (or (zerop (length a))
        (string= a b)
        (uiop:string-prefix-p (concatenate 'string a "/") b))))

(defun worker-contain-spec (binary closure &key cwd read-only spill-dir mask-dir)
  "Build the readable container spec plist consumed by `cl-ag --contain SPEC-FILE`.
Mounts CLOSURE read-only, CWD read-only in plan mode or read-write in normal mode,
SPILL-DIR read-write for private spill logs, and masks credential dirs when CWD contains HOME."
  (let* ((resolved-cwd (fs:realpath-resolve (or cwd (fs:cwd))))
         (home (fs:realpath-resolve "~"))
         (policy-path (posix:getenv "CL_AG_POLICY_PATH"))
         (shares (append (unless read-only (list (cons resolved-cwd resolved-cwd)))
                         (when (and spill-dir (plusp (length spill-dir)))
                           (list (cons spill-dir spill-dir)))))
         (exposes (append (when read-only (list (cons resolved-cwd resolved-cwd)))
                          (when (and policy-path (plusp (length policy-path)) (probe-file policy-path))
                            (list (cons (fs:realpath-resolve policy-path) policy-path)))
                          (when (and mask-dir (path-ancestor-or-equal-p resolved-cwd home))
                            (loop for sub in '(".ssh" ".gnupg" ".aws" ".password-store")
                                  for target = (format nil "~a/~a" (string-right-trim "/" home) sub)
                                  when (probe-file target)
                                    collect (cons mask-dir target)))))
         (env (remove nil
                      (list "HOME=/home/sandbox"
                            (format nil "USER=~a" (or (posix:getenv "USER") "sandbox"))
                            (format nil "LANG=~a" (or (posix:getenv "LANG") "C.UTF-8"))
                            "LC_ALL=C.UTF-8"
                            "PATH="
                            (when spill-dir (format nil "TMPDIR=~a" spill-dir))
                            (when (and policy-path (plusp (length policy-path)))
                              (format nil "CL_AG_POLICY_PATH=~a" policy-path))))))
    (list :closure closure
          :shares shares
          :exposes exposes
          :cwd resolved-cwd
          :path ""
          :env env
          :argv (list binary "--worker" "--stdio" "--cwd" resolved-cwd))))

(defun worker-container-command (client &key cwd read-only spill-dir mask-dir load-path)
  "Build (VALUES PROGRAM ARGS) launching cl-ag --worker inside a networkless `guix shell --container`.
Mounts CWD read-only (--expose) in plan mode and read-write (--share) in normal mode,
shares SPILL-DIR for private spill files, and masks credential directories when CWD contains HOME."
  (declare (ignore client))
  (let* ((resolved-cwd (fs:realpath-resolve (or cwd (fs:cwd))))
         (guix-dir (or load-path (uiop:getenvp "CL_AG_GUIX_LOAD_PATH")))
         (home (fs:realpath-resolve "~"))
         (policy-path (posix:getenv "CL_AG_POLICY_PATH"))
         (mount-flag (if read-only "--expose" "--share")))
    (values
     "guix"
     (append
      (list "shell" "--container" "--no-cwd")
      (when guix-dir (list (format nil "--load-path=~a" guix-dir)))
      (list "cl-ag" "--preserve=LANG" "--preserve=USER" "--preserve=TMPDIR")
      (when (and policy-path (plusp (length policy-path)) (probe-file policy-path))
        (let ((real-pol (fs:realpath-resolve policy-path)))
          (list "--preserve=CL_AG_POLICY_PATH"
                (format nil "--expose=~a=~a" real-pol policy-path))))
      (list (format nil "~a=~a=~a" mount-flag resolved-cwd resolved-cwd))
      (when (and spill-dir (plusp (length spill-dir)))
        (list (format nil "--share=~a=~a" spill-dir spill-dir)))
      (when (and mask-dir (path-ancestor-or-equal-p resolved-cwd home))
        (loop for sub in '(".ssh" ".gnupg" ".aws" ".password-store")
              for target = (format nil "~a/~a" (string-right-trim "/" home) sub)
              when (probe-file target)
                collect (format nil "--expose=~a=~a" mask-dir target)))
      (list "--" "cl-ag" "--worker" "--stdio" "--cwd" resolved-cwd)))))

(defun make-private-temp-dir (prefix)
  "Create a private mode-0700 directory under /tmp with PREFIX and return its path."
  (loop repeat 20
        for candidate = (format nil "/tmp/~a-~d-~36r"
                                prefix (posix:getpid)
                                (random (expt 36 5) (make-random-state t)))
        do (handler-case
               (progn
                 (posix:mkdir candidate #o700)
                 (return candidate))
             (posix:syscall-error (c)
               (unless (= (posix:syscall-errno c) posix:eexist)
                 (error c))))
        finally (error 'cl-ag-error :format-control "Could not create private temp directory for ~a."
                                    :format-arguments (list prefix))))

(defun worker-container-environment (spill-dir)
  "Return the scrubbed host environment for launching `guix shell --container` with TMPDIR set."
  (let ((base (remove-if (lambda (e) (uiop:string-prefix-p "TMPDIR=" e))
                         (scrubbed-child-environment))))
    (if spill-dir
        (cons (format nil "TMPDIR=~a" spill-dir) base)
        base)))

(defun worker-environment ()
  "Build the minimal, secret-free environment passed to the isolated Lisp worker."
  (remove nil
          (list (format nil "HOME=~a" (or (posix:getenv "HOME") "/tmp"))
                (format nil "USER=~a" (or (posix:getenv "USER") ""))
                (format nil "LANG=~a" (or (posix:getenv "LANG") "en_US.utf8"))
                "PATH="
                (let ((loc (posix:getenv "GUIX_LOCPATH")))
                  (when loc (format nil "GUIX_LOCPATH=~a" loc)))
                (let ((pol (posix:getenv "CL_AG_POLICY_PATH")))
                  (when pol (format nil "CL_AG_POLICY_PATH=~a" pol))))))

(defun worker-send-json (proc object)
  "Write JSON-encoded OBJECT line to worker PROC stdin."
  (let ((in (sb-ext:process-input proc)))
    (json:stringify object :stream in)
    (terpri in)
    (finish-output in)))

(defun worker-read-line-bounded (stream deadline &key check-cancel)
  "Read one line from STREAM without blocking past DEADLINE or cancellation.
Returns (VALUES LINE STATUS) where STATUS is :OK, :EOF, :TIMEOUT, or :CANCELLED."
  (if (and (null deadline) (not check-cancel))
      (let ((line (read-line stream nil :eof)))
        (if (eq line :eof) (values nil :eof) (values line :ok)))
      (let ((buf (make-string-output-stream)))
        (loop
          (let ((ch (handler-case (read-char-no-hang stream nil :eof)
                      (error () :eof))))
            (cond
              ((eq ch :eof)
               (let ((partial (get-output-stream-string buf)))
                 (return (if (plusp (length partial))
                             (values partial :ok)
                             (values nil :eof)))))
              ((characterp ch)
               (if (char= ch #\Newline)
                   (return (values (string-right-trim '(#\Return) (get-output-stream-string buf)) :ok))
                   (write-char ch buf)))
              ((and check-cancel (cancelled-p))
               (return (values nil :cancelled)))
              ((and deadline (>= (get-internal-real-time) deadline))
               (return (values nil :timeout)))
              (t
               (sleep 0.01))))))))

(defun worker-read-json (proc &key deadline check-cancel)
  "Read and decode one NDJSON line from worker PROC stdout with optional DEADLINE and cancel check.
Returns (VALUES DECODED STATUS) where STATUS is :OK, :TIMEOUT, or :CANCELLED."
  (multiple-value-bind (line status)
      (worker-read-line-bounded (sb-ext:process-output proc) deadline :check-cancel check-cancel)
    (ecase status
      (:ok (values (json:parse line) :ok))
      (:eof (error 'cl-ag-error :format-control "Isolated SBCL worker exited unexpectedly."))
      (:timeout (values nil :timeout))
      (:cancelled (values nil :cancelled)))))

(defun worker-kill-process-unlocked (client)
  "Terminate, reap, and close CLIENT's worker process while caller holds WORKER-LOCK."
  (let ((proc (worker-process client)))
    (when proc
      (setf (worker-process client) nil)
      (when (sb-ext:process-alive-p proc)
        (ignore-errors (sb-ext:process-kill proc 15))
        (sleep 0.1)
        (when (sb-ext:process-alive-p proc)
          (ignore-errors (sb-ext:process-kill proc 9))))
      (ignore-errors (sb-ext:process-wait proc))
      (ignore-errors (sb-ext:process-close proc))))
  (when (worker-spec-file client)
    (ignore-errors (delete-file (worker-spec-file client)))
    (setf (worker-spec-file client) nil))
  (when (worker-launch-dir client)
    (ignore-errors (posix:rmdir (worker-launch-dir client)))
    (setf (worker-launch-dir client) nil))
  (when (worker-mask-dir client)
    (ignore-errors (posix:rmdir (worker-mask-dir client)))
    (setf (worker-mask-dir client) nil))
  (when (worker-spill-dir client)
    (ignore-errors (posix:rmdir (worker-spill-dir client)))
    (setf (worker-spill-dir client) nil))
  (setf (worker-containerized-p client) nil))

(defun worker-sync-mode-unlocked (client proc enabled)
  "Send set-mode to live worker PROC while caller holds WORKER-LOCK."
  (let ((id (prog1 (worker-next-id client) (incf (worker-next-id client))))
        (deadline (+ (get-internal-real-time) (* 5 internal-time-units-per-second))))
    (worker-send-json proc (json-object "id" id "op" "set-mode" "readOnly" (if enabled t nil)))
    (multiple-value-bind (frame status) (worker-read-json proc :deadline deadline)
      (declare (ignore frame))
      (unless (eq status :ok)
        (worker-kill-process-unlocked client)
        (error 'cl-ag-error :format-control "Timed out synchronizing worker read-only mode.")))))

(defun ensure-worker-started (client)
  "Start the isolated SBCL worker process if not currently alive, cleaning up any dead process."
  (let ((proc (worker-process client)))
    (unless (and proc (sb-ext:process-alive-p proc))
      (when proc
        (worker-kill-process-unlocked client))
      (let* ((mode (worker-sandbox-mode client))
             (use-container (not (eq mode :off)))
             (cwd (or (worker-cwd client) (fs:cwd)))
             (spill-dir (when use-container (make-private-temp-dir "cl-ag-worker-tmp")))
             (mask-dir (when use-container (make-private-temp-dir "cl-ag-worker-mask")))
             (launch-dir (when (eq mode :contain) (make-private-temp-dir "cl-ag-contain")))
             (spec-file (when launch-dir (format nil "~a/launch.sexp" launch-dir))))
        (setf (worker-spill-dir client) spill-dir
              (worker-mask-dir client) mask-dir
              (worker-launch-dir client) launch-dir
              (worker-spec-file client) spec-file
              (worker-containerized-p client) use-container)
        (multiple-value-bind (program args env timeout-sec)
            (ecase mode
              (:contain
               (let* ((bin (or (resolve-worker-binary-path client)
                               (error 'cl-ag-error :format-control "Could not locate cl-ag binary for --contain.")))
                      (store-item (or (store-item-for-path bin)
                                      (error 'cl-ag-error :format-control "Binary ~a is not in /gnu/store for --contain."
                                                          :format-arguments (list bin))))
                      (closure (or (resolve-store-closure store-item)
                                   (error 'cl-ag-error :format-control "Could not resolve Guix store closure for ~a."
                                                       :format-arguments (list store-item))))
                      (spec (worker-contain-spec bin closure
                                                 :cwd cwd
                                                 :read-only (worker-read-only-p client)
                                                 :spill-dir spill-dir
                                                 :mask-dir mask-dir)))
                 (with-open-file (out spec-file :direction :output :if-exists :supersede :external-format :utf-8)
                   (with-standard-io-syntax
                     (let ((*print-readably* t) (*print-pretty* nil))
                       (prin1 spec out)
                       (terpri out))))
                 (values bin (list "--contain" spec-file) (worker-environment) 15)))
              (:guix
               (multiple-value-bind (prog cmd-args)
                   (worker-container-command client
                                             :cwd cwd
                                             :read-only (worker-read-only-p client)
                                             :spill-dir spill-dir
                                             :mask-dir mask-dir)
                 (values prog cmd-args (worker-container-environment spill-dir) 60)))
              (:off
               (values (or (resolve-worker-binary-path client) "cl-ag")
                       '("--worker" "--stdio") (worker-environment) 15)))
          (let ((new-proc (sb-ext:run-program
                           program args
                           :search t
                           :directory (uiop:ensure-directory-pathname cwd)
                           :environment env
                           :external-format '(:utf-8 :replacement #\?)
                           :input :stream
                           :output :stream
                           :error nil
                           :wait nil))
                (deadline (+ (get-internal-real-time)
                             (* timeout-sec internal-time-units-per-second))))
            (setf (worker-process client) new-proc)
            (multiple-value-bind (ready status) (worker-read-json new-proc :deadline deadline)
              (unless (and (eq status :ok) (equal (gethash "type" ready) "ready"))
                (worker-kill-process-unlocked client)
                (error 'cl-ag-error
                       :format-control "Unexpected worker startup frame (~a): ~s"
                       :format-arguments (list status ready))))
            (when (worker-read-only-p client)
              (worker-sync-mode-unlocked client new-proc t)))))))
  (worker-process client))

(defun worker-set-read-only (client enabled)
  "Synchronize read-only plan mode state with the isolated SBCL worker.
Restarts containerized workers so kernel bind mounts switch between --expose and --share."
  (bt:with-lock-held ((worker-lock client))
    (let ((flag (not (null enabled)))
          (changed (not (eq (not (null enabled)) (worker-read-only-p client)))))
      (setf (worker-read-only-p client) flag)
      (let ((proc (worker-process client)))
        (when (and proc (sb-ext:process-alive-p proc))
          (if (and changed (worker-containerized-p client))
              (worker-kill-process-unlocked client)
              (worker-sync-mode-unlocked client proc flag))))))
  enabled)

(defun worker-close (client)
  "Gracefully shut down the isolated SBCL worker process if running."
  (bt:with-lock-held ((worker-lock client))
    (let ((proc (worker-process client)))
      (when proc
        (when (sb-ext:process-alive-p proc)
          (ignore-errors
            (worker-send-json proc (json-object "id" (incf (worker-next-id client))
                                                "op" "quit")))
          (sleep 0.05))
        (worker-kill-process-unlocked client))))
  t)

(defun format-worker-frame (frame)
  "Format a decoded worker NDJSON result FRAME into (VALUES TEXT OK-P IMAGES DIFF)."
  (let ((ok (not (null (gethash "ok" frame))))
        (output (or (gethash "output" frame) ""))
        (diff (or (gethash "diff" frame) ""))
        (values (gethash "values" frame))
        (err (or (gethash "error" frame) ""))
        (bt (or (gethash "backtrace" frame) ""))
        (truncated (gethash "truncated" frame))
        (spill (or (gethash "fullOutputPath" frame) ""))
        (images-vec (gethash "images" frame))
        (parts nil))
    (when (plusp (length output))
      (push (string-right-trim '(#\Newline) output) parts))
    (when (plusp (length diff))
      (push (string-right-trim '(#\Newline) diff) parts))
    (if ok
        (cond
          ((and (vectorp values) (plusp (length values)) (zerop (length diff)))
           (push (format nil "=> ~{~a~^~%=> ~}" (coerce values 'list)) parts))
          ((null parts)
           (push "(No output.)" parts)))
        (progn
          (push (format nil "ERROR: ~a" (if (plusp (length err)) err "Evaluation failed")) parts)
          (when (plusp (length bt))
            (push (string-right-trim '(#\Newline) bt) parts))))
    (when (and truncated (plusp (length spill)))
      (push (format nil "[Output truncated; full output saved to ~a]" spill) parts))
    (let ((images (when (vectorp images-vec)
                    (loop for img across images-vec
                          collect (list :mime-type (gethash "mimeType" img)
                                        :data (gethash "data" img))))))
      (values (format nil "~{~a~^~%~}" (nreverse parts)) ok images diff))))

(defun worker-eval (client code &key (timeout 60) reset (read-only nil read-only-p))
  "Evaluate Common Lisp CODE in the isolated worker with a client-side deadline and cancel check.
Returns (VALUES TEXT OK-P IMAGES DIFF)."
  (when (worker-eval-fn client)
    (return-from worker-eval
      (funcall (worker-eval-fn client) code :timeout timeout :reset reset)))
  (when reset
    (worker-close client))
  (bt:with-lock-held ((worker-lock client))
    (when read-only-p
      (let ((desired (not (null read-only))))
        (when (not (eq desired (worker-read-only-p client)))
          (setf (worker-read-only-p client) desired)
          (when (and (worker-process client) (worker-containerized-p client))
            (worker-kill-process-unlocked client)))))
    (let* ((proc (ensure-worker-started client))
           (effective-ro (if read-only-p (not (null read-only)) (worker-read-only-p client))))
      (unless (or (worker-containerized-p client)
                  (eq effective-ro (worker-read-only-p client)))
        (setf (worker-read-only-p client) effective-ro)
        (worker-sync-mode-unlocked client proc effective-ro))
      (let* ((id (prog1 (worker-next-id client) (incf (worker-next-id client))))
             (deadline (+ (get-internal-real-time)
                          (round (* (+ (max 0.1 timeout) 2.0) internal-time-units-per-second)))))
        (worker-send-json proc (json-object "id" id "op" "eval" "code" code "timeout" timeout))
        (loop
          (multiple-value-bind (frame status)
              (worker-read-json proc :deadline deadline :check-cancel t)
            (cond
              ((and (eq status :ok)
                    (equal (gethash "type" frame) "result")
                    (eql (gethash "id" frame) id))
               (return (format-worker-frame frame)))
              ((eq status :ok) nil)
              (t
               (ignore-errors
                 (worker-send-json proc (json-object "id" (incf (worker-next-id client))
                                                     "op" "interrupt")))
               (let ((grace (+ (get-internal-real-time)
                               (round (* 1.0 internal-time-units-per-second)))))
                 (loop
                   (multiple-value-bind (gframe gstatus)
                       (handler-case (worker-read-json proc :deadline grace)
                         (error () (values nil :eof)))
                     (cond
                       ((and (eq gstatus :ok)
                             (equal (gethash "type" gframe) "result")
                             (eql (gethash "id" gframe) id))
                        (if (eq status :cancelled)
                            (error 'agent-aborted :format-control "Lisp evaluation cancelled.")
                            (return-from worker-eval (format-worker-frame gframe))))
                       ((eq gstatus :ok) nil)
                       (t
                        (worker-kill-process-unlocked client)
                        (if (eq status :cancelled)
                            (error 'agent-aborted :format-control "Lisp evaluation cancelled.")
                            (return-from worker-eval
                              (values (format nil "ERROR: Lisp evaluation exceeded deadline (~a s); worker restarted."
                                              timeout)
                                      nil nil ""))))))))))))))))
