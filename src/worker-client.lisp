;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *worker-client* nil
  "Active WORKER-CLIENT instance managing the sandboxed, secret-free SBCL image.")

(defvar *worker-init-lock* (bt:make-lock "cl-ag-worker-init")
  "Serializes lazy creation of worker clients.")

(defparameter *max-eval-timeout* 86400
  "Largest timeout in seconds accepted for one worker evaluation.")

(defparameter *guix-daemon-socket* "/var/guix/daemon-socket/socket"
  "Guix daemon socket that must exist before the worker sandbox can start.")

(defparameter *expose-variable-scanner*
  (re:create-scanner "(?:PATH|DIRS)$|^GUIX_PROFILE$|_CONF$|_CERT_(?:FILE|DIR)$|_CAINFO$|_CA_BUNDLE$")
  "Pattern matching names of environment variables whose absolute entries are exposed to the worker.")

(defparameter *never-exposed-paths*
  '("/run/setuid-programs" "/run/privileged/bin" "~/.cache/common-lisp")
  "Directories never exposed to the worker: the setuid program directories and the host's ASDF cache.")

(defclass worker-client ()
  ((cwd :initarg :cwd :initform nil :accessor worker-cwd)
   (request-fn :initarg :request-fn :initform nil :reader worker-request-fn)
   (process :initform nil :accessor worker-process)
   (mask-dir :initform nil :accessor worker-mask-dir)
   (next-id :initform 0 :accessor worker-next-id)
   (pending :initform (make-hash-table) :reader worker-pending)
   (lock :initform (bt:make-lock "cl-ag-worker") :reader worker-lock))
  (:documentation "Manages the project's one secret-free SBCL image running `cl-ag --worker
--stdio` under `guix shell --container --network --nesting`, speaking NDJSON over its standard
streams. Requests from every session run concurrently: a reader thread hands each reply to the
request with its id and serves the image's calls to the controller. PENDING maps request ids to
(REPLY . PROCESS). REQUEST-FN, when set, answers each request frame in place of an image."))

(defun ensure-worker-client (&optional cwd)
  "Return the active *WORKER-CLIENT*, initializing one thread-safely if needed."
  (or *worker-client*
      (bt:with-lock-held (*worker-init-lock*)
        (or *worker-client*
            (setf *worker-client*
                  (make-instance 'worker-client :cwd (or cwd (fs:cwd))))))))

(defun guix-binary-available-p ()
  "Return true when guix is executable on PATH and the Guix daemon socket exists."
  (and (probe-file *guix-daemon-socket*)
       (let ((path (or (posix:getenv "PATH") "")))
         (some (lambda (dir)
                 (and (plusp (length dir))
                      (let ((candidate (format nil "~a/guix" (string-right-trim "/" dir))))
                        (and (probe-file candidate)
                             (handler-case (progn (posix:access candidate posix:x-ok) t)
                               (posix:syscall-error () nil))))))
               (uiop:split-string path :separator '(#\:))))))

(defun path-ancestor-or-equal-p (ancestor target)
  "Return true when normalized POSIX directory ANCESTOR equals or contains TARGET."
  (let ((a (string-right-trim "/" ancestor))
        (b (string-right-trim "/" target)))
    (or (zerop (length a))
        (string= a b)
        (uiop:string-prefix-p (concatenate 'string a "/") b))))

(defun worker-state-directory (cwd)
  "Return the per-project state directory for project CWD, creating it and its spill and cache
subdirectories with mode 0700. It lives under XDG_STATE_HOME or ~/.local/state."
  (let* ((project (fs:realpath-resolve cwd))
         (base (or (uiop:getenvp "XDG_STATE_HOME")
                   (format nil "~a/.local/state" (or (posix:getenv "HOME") "/tmp"))))
         (dir (format nil "~a/cl-ag/projects/~a-~a" (string-right-trim "/" base)
                      (subseq project (1+ (position #\/ project :from-end t)))
                      (subseq (sha256-hex project) 0 16)))
         (fs::*bypass-guards* t))
    (dolist (sub '("" "/spill" "/cache") dir)
      (fs:mkdir (concatenate 'string dir sub) :mode #o700))))

(defun expose-directory (item)
  "Return the normalized directory named by absolute path ITEM (its parent when ITEM is not a
directory), or NIL when ITEM does not exist."
  (let* ((lexical (fs:resolve-path item))
         (mode (handler-case (posix:stat-mode (posix:stat lexical))
                 (posix:syscall-error () nil))))
    (cond ((null mode) nil)
          ((posix:s-isdir mode) lexical)
          (t (subseq lexical 0 (max 1 (position #\/ lexical :from-end t)))))))

(defun worker-exposes (writable &optional (environment (scrubbed-child-environment)))
  "Return (SOURCE . TARGET) read-only mounts, sorted by TARGET, for every existing directory
named by ENVIRONMENT's path variables. SOURCE is the resolved directory and TARGET its path as
named. Entries in the store, under a protected or never-exposed path, under one of the WRITABLE
directories, or already visible through another mount are skipped."
  (let ((never (mapcar #'fs:resolve-path *never-exposed-paths*))
        (candidates nil)
        (kept nil))
    (flet ((under-p (dirs target source)
             "True when TARGET or SOURCE lies in one of DIRS."
             (some (lambda (dir)
                     (or (path-ancestor-or-equal-p dir target)
                         (path-ancestor-or-equal-p dir source)))
                   dirs)))
      (dolist (entry environment)
        (let ((eq-pos (position #\= entry)))
          (when (and eq-pos (re:scan *expose-variable-scanner* entry :end eq-pos))
            (dolist (item (uiop:split-string (subseq entry (1+ eq-pos)) :separator ":"))
              (let* ((target (and (uiop:string-prefix-p "/" item) (expose-directory item)))
                     (source (and target (fs:realpath-resolve target))))
                (unless (or (null target)
                            (path-ancestor-or-equal-p "/gnu/store" target)
                            (fs:protected-path-p target)
                            (under-p writable target source)
                            (under-p never target source))
                  (pushnew (cons source target) candidates :test #'equal))))))))
    (dolist (expose (sort candidates #'string< :key #'cdr) (nreverse kept))
      (unless (some (lambda (k)
                      (and (path-ancestor-or-equal-p (cdr k) (cdr expose))
                           (string= (car expose)
                                    (concatenate 'string (car k)
                                                 (subseq (cdr expose) (length (cdr k)))))))
                    kept)
        (push expose kept)))))

(defun project-env-files (dir)
  "Return the files named .env under DIR."
  (loop for name in (handler-case (fs::dir-entries dir) (posix:syscall-error () nil))
        for path = (format nil "~a/~a" dir name)
        for mode = (handler-case (posix:stat-mode (posix:lstat path))
                     (posix:syscall-error () nil))
        when (and mode (posix:s-isdir mode))
          nconc (project-env-files path)
        when (and mode (posix:s-isreg mode) (string= name ".env"))
          collect path))

(defun worker-container-command (cwd state-dir &key mask-dir load-path
                                                    (environment (scrubbed-child-environment)))
  "Build (VALUES PROGRAM ARGS) launching cl-ag --worker under `guix shell --container --network
--nesting`. Shares CWD and STATE-DIR writable and preserves ENVIRONMENT, exposing its path
directories read-only. With MASK-DIR (holding an empty `file`), masks the project's .env files.
.git/hooks and .git/config are mounted read-only."
  (let* ((resolved-cwd (fs:realpath-resolve cwd))
         (guix-dir (or load-path (uiop:getenvp "CL_AG_GUIX_LOAD_PATH")))
         (policy-path (posix:getenv "CL_AG_POLICY_PATH")))
    (flet ((expose (source target)
             "Format a read-only guix shell mount of SOURCE at TARGET."
             (format nil "--expose=~a=~a" source target)))
      (values
       "guix"
       (append
        (list "shell" "--container" "--network" "--nesting" "--no-cwd")
        (when guix-dir (list (format nil "--load-path=~a" guix-dir)))
        (list "cl-ag" "--preserve=^")
        (loop for (source . target) in (worker-exposes (list resolved-cwd state-dir "/tmp") environment)
              collect (expose source target))
        (when (and policy-path (plusp (length policy-path)) (probe-file policy-path))
          (list (expose (fs:realpath-resolve policy-path) policy-path)))
        (list (format nil "--share=~a=~a" resolved-cwd resolved-cwd)
              (format nil "--share=~a=~a" state-dir state-dir))
        (loop for sub in '(".git/hooks" ".git/config")
              for path = (format nil "~a/~a" resolved-cwd sub)
              when (probe-file path)
                collect (expose path path))
        (when mask-dir
          (loop for path in (project-env-files resolved-cwd)
                collect (expose (format nil "~a/file" mask-dir) path)))
        (list "--" "cl-ag" "--worker" "--stdio" "--cwd" resolved-cwd))))))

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

(defun make-mask-dir ()
  "Create a private temp directory holding an empty file `file` for masking."
  (let ((dir (make-private-temp-dir "cl-ag-worker-mask")))
    (posix:close (posix:open (format nil "~a/file" dir) (logior posix:o-wronly posix:o-creat) #o600))
    dir))

(defun worker-container-environment (state-dir)
  "Return the scrubbed host environment for `guix shell`, with TMPDIR set to STATE-DIR's spill
directory and XDG_CACHE_HOME to its cache directory, so the image keeps its own ASDF cache."
  (list* (format nil "TMPDIR=~a/spill" state-dir)
         (format nil "XDG_CACHE_HOME=~a/cache" state-dir)
         (remove-if (lambda (e)
                      (or (uiop:string-prefix-p "TMPDIR=" e)
                          (uiop:string-prefix-p "XDG_CACHE_HOME=" e)))
                    (scrubbed-child-environment))))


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
  (let ((mask (worker-mask-dir client)))
    (when mask
      (ignore-errors (posix:unlink (format nil "~a/file" mask)))
      (ignore-errors (posix:rmdir (format nil "~a/dir" mask)))
      (ignore-errors (posix:rmdir mask))
      (setf (worker-mask-dir client) nil))))

(defun ensure-worker-started (client)
  "Start the sandboxed SBCL worker process if not currently alive, cleaning up any dead process.
Signals CL-AG-ERROR when Guix is unavailable, since the worker has no other sandbox."
  (let ((proc (worker-process client)))
    (unless (and proc (sb-ext:process-alive-p proc))
      (when proc
        (worker-kill-process-unlocked client))
      (unless (guix-binary-available-p)
        (error 'cl-ag-error
               :format-control "Cannot start the Lisp image: its sandbox needs guix on PATH and the Guix daemon socket ~a."
               :format-arguments (list *guix-daemon-socket*)))
      (let* ((cwd (or (worker-cwd client) (fs:cwd)))
             (state-dir (worker-state-directory cwd))
             (log (format nil "~a/worker.log" state-dir))
             (mask-dir (setf (worker-mask-dir client) (make-mask-dir))))
        (multiple-value-bind (program args)
            (worker-container-command cwd state-dir :mask-dir mask-dir)
          (let ((new-proc (sb-ext:run-program
                           program args
                           :search t
                           :directory (uiop:ensure-directory-pathname cwd)
                           :environment (worker-container-environment state-dir)
                           :external-format '(:utf-8 :replacement #\?)
                           :input :stream
                           :output :stream
                           :error log
                           :if-error-exists :supersede
                           :wait nil))
                (deadline (+ (get-internal-real-time)
                             (* 300 internal-time-units-per-second))))
            (setf (worker-process client) new-proc)
            (multiple-value-bind (ready status)
                (handler-case (worker-read-json new-proc :deadline deadline)
                  (cl-ag-error () (values nil :eof)))
              (unless (and (eq status :ok) (equal (gethash "type" ready) "ready"))
                (worker-kill-process-unlocked client)
                (error 'cl-ag-error
                       :format-control "Lisp image failed to start (~(~a~)); see ~a."
                       :format-arguments (list status log))))
            (bt:make-thread (lambda () (worker-read-loop client new-proc))
                            :name "cl-ag-worker-reader"))))))
  (worker-process client))

(defun worker-start (client)
  "Start CLIENT's image now unless it is running or REQUEST-FN stands in for it."
  (unless (worker-request-fn client)
    (bt:with-lock-held ((worker-lock client))
      (ensure-worker-started client))))

(defun worker-read-loop (client proc)
  "Read frames from image PROC until it exits, handing each reply to the request waiting for its
id and serving each call from the image in its own thread. When PROC exits, the requests still
waiting on it fail."
  (unwind-protect
       (loop for line = (ignore-errors (read-line (sb-ext:process-output proc) nil))
             while line
             do (let ((frame (ignore-errors (json:parse line))))
                  (when (hash-table-p frame)
                    (cond ((equal (gethash "type" frame) "call")
                           (bt:make-thread
                            (lambda ()
                              (ignore-errors
                                (worker-write client (image-call-reply frame (worker-cwd client)))))
                            :name "cl-ag-image-call"))
                          ((not (equal (gethash "type" frame) "chunk"))
                           (bt:with-lock-held ((worker-lock client))
                             (let ((box (gethash (gethash "id" frame) (worker-pending client))))
                               (when box
                                 (setf (car box) frame)))))))))
    (bt:with-lock-held ((worker-lock client))
      (loop for id being the hash-keys of (worker-pending client) using (hash-value box)
            when (eq (cdr box) proc)
              do (remhash id (worker-pending client))))))

(defun worker-write (client object)
  "Write OBJECT as one NDJSON line to CLIENT's image when it is running."
  (bt:with-lock-held ((worker-lock client))
    (let ((proc (worker-process client)))
      (when proc
        (worker-send-json proc object)))))

(defun worker-forget (client id)
  "Stop waiting for the reply to request ID."
  (bt:with-lock-held ((worker-lock client))
    (remhash id (worker-pending client))))

(defun worker-await (client id &key deadline check-cancel)
  "Wait for the reply to request ID. Returns (VALUES FRAME STATUS), STATUS being :OK (the request
is then forgotten), :TIMEOUT or :CANCELLED; signals CL-AG-ERROR when the image exits first."
  (loop
    (let ((box (bt:with-lock-held ((worker-lock client))
                 (gethash id (worker-pending client)))))
      (cond ((null box)
             (error 'cl-ag-error :format-control "Isolated SBCL worker exited unexpectedly."))
            ((car box)
             (worker-forget client id)
             (return (values (car box) :ok)))
            ((and check-cancel (cancelled-p))
             (return (values nil :cancelled)))
            ((and deadline (>= (get-internal-real-time) deadline))
             (return (values nil :timeout)))
            (t (sleep 0.01))))))

(defun worker-exchange (client request &key deadline check-cancel)
  "Send REQUEST, a JSON object, to CLIENT's image, starting it when needed, and wait for the
reply with the id it is given. Returns (VALUES FRAME STATUS ID) as WORKER-AWAIT does. With
REQUEST-FN set, that function's result is the reply."
  (when (worker-request-fn client)
    (return-from worker-exchange (values (funcall (worker-request-fn client) request) :ok nil)))
  (let ((id (bt:with-lock-held ((worker-lock client))
              (let ((proc (ensure-worker-started client))
                    (id (incf (worker-next-id client))))
                (setf (gethash "id" request) id
                      (gethash id (worker-pending client)) (cons nil proc))
                (worker-send-json proc request)
                id))))
    (multiple-value-bind (frame status)
        (worker-await client id :deadline deadline :check-cancel check-cancel)
      (values frame status id))))

(defun worker-close (client)
  "Shut down CLIENT's image if running; the next request starts a new one."
  (bt:with-lock-held ((worker-lock client))
    (let ((proc (worker-process client)))
      (when proc
        (when (sb-ext:process-alive-p proc)
          (ignore-errors (worker-send-json proc (json-object "op" "quit")))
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

(defun worker-run (client request timeout)
  "Run eval or tool REQUEST in CLIENT's image and return (VALUES TEXT OK-P IMAGES DIFF). With a
TIMEOUT the controller waits TIMEOUT plus 2 seconds; then, or on cancellation, it interrupts the
evaluation and leaves the image running."
  (multiple-value-bind (frame status id)
      (worker-exchange client request
                       :deadline (when timeout
                                   (+ (get-internal-real-time)
                                      (round (* (+ (max 0.1 timeout) 2.0)
                                                internal-time-units-per-second))))
                       :check-cancel t)
    (if (eq status :ok)
        (format-worker-frame frame)
        (progn
          (ignore-errors (worker-write client (json-object "op" "interrupt" "target" id)))
          (multiple-value-bind (grace grace-status)
              (handler-case
                  (worker-await client id :deadline (+ (get-internal-real-time)
                                                       internal-time-units-per-second))
                (cl-ag-error () (values nil :eof)))
            (worker-forget client id)
            (cond ((eq status :cancelled)
                   (error 'agent-aborted :format-control "Lisp evaluation cancelled."))
                  ((eq grace-status :ok)
                   (format-worker-frame grace))
                  (t
                   (values (format nil "ERROR: Lisp evaluation exceeded its deadline (~a s) and did not stop when interrupted."
                                   timeout)
                           nil nil ""))))))))

(defun worker-eval (client code &key (timeout 60) reset session)
  "Evaluate Common Lisp CODE in CLIENT's image with *SESSION-ID* bound to SESSION there.
TIMEOUT is capped at *MAX-EVAL-TIMEOUT* seconds; RESET restarts the image first.
Returns (VALUES TEXT OK-P IMAGES DIFF)."
  (setf timeout (min timeout *max-eval-timeout*))
  (when reset
    (worker-close client))
  (worker-run client
              (json-object "op" "eval" "code" code "timeout" timeout "session" session)
              timeout))

(defun worker-tool (client name arguments)
  "Run structured file tool NAME with JSON ARGUMENTS through DISPATCH-TOOL in CLIENT's image.
Returns (VALUES TEXT OK-P IMAGES DIFF)."
  (worker-run client (json-object "op" "tool" "name" name "arguments" arguments) nil))

(defun worker-context-request (client request)
  "Exchange context REQUEST with CLIENT's image and return the reply frame; signal AGENT-ABORTED
when the turn is cancelled first."
  (multiple-value-bind (frame status id) (worker-exchange client request :check-cancel t)
    (unless (eq status :ok)
      (worker-forget client id)
      (error 'agent-aborted :format-control "Turn cancelled."))
    frame))

(defun worker-get-context (client session-id)
  "Return (VALUES CONTEXT PRESENT-P ERROR) for SESSION-ID's context in CLIENT's image. CONTEXT is
read with *READ-EVAL* off; PRESENT-P is false when the image holds none; ERROR describes a
context that could not be printed or read back."
  (let* ((frame (worker-context-request client (json-object "op" "get-context" "session" session-id)))
         (printed (gethash "context" frame))
         (error-text (gethash "error" frame)))
    (cond ((plusp (length error-text)) (values nil t error-text))
          ((not (stringp printed)) (values nil nil nil))
          (t (handler-case (values (with-standard-io-syntax
                                     (let ((*read-eval* nil))
                                       (read-from-string printed)))
                                   t nil)
               (error (condition) (values nil t (princ-to-string condition))))))))

(defun worker-set-context (client session-id context)
  "Store the list CONTEXT, printed readably, as SESSION-ID's context in CLIENT's image."
  (worker-context-request client
                          (json-object "op" "set-context" "session" session-id
                                       "context" (with-standard-io-syntax
                                                   (let ((*print-pretty* nil)
                                                         (*print-readably* t))
                                                     (prin1-to-string context))))))

(defun image-call-reply (frame cwd)
  "Run the controller function named by the image's call FRAME and return the reply frame.
host-exit goes through HOST-EXIT, defaulting to CWD, and mcp-call through AUTHORIZED-MCP-CALL;
both are judged under the shared permission mode with the global *APPROVER*."
  (let ((args (gethash "arguments" frame))
        (name (gethash "name" frame))
        (reply (json-object "op" "reply" "id" (gethash "id" frame))))
    (handler-case
        (setf (gethash "value" reply)
              (cond
                ((equal name "host-exit")
                 (let* ((dir (gethash "cwd" args))
                        (limit (gethash "timeout" args))
                        (res (host-exit (coerce (gethash "argv" args) 'list)
                                        :cwd (if (stringp dir) dir cwd)
                                        :timeout (if (realp limit) limit 120))))
                   (json-object "ok" (getf res :ok)
                                "exitCode" (getf res :exit-code)
                                "timedOut" (getf res :timed-out)
                                "output" (getf res :output)
                                "truncated" (getf res :truncated)
                                "fullOutputPath" (getf res :full-output-path))))
                ((equal name "mcp-call")
                 (authorized-mcp-call (gethash "server" args) (gethash "tool" args)
                                      (gethash "arguments" args) cwd))
                (t (error 'cl-ag-error :format-control "Unknown controller function: ~a"
                                       :format-arguments (list name))))
              (gethash "ok" reply) t)
      (error (condition)
        (setf (gethash "ok" reply) nil
              (gethash "error" reply) (princ-to-string condition))))
    reply))
