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

(defparameter *guix-container-paths*
  '("/proc" "/sys" "/dev" "/tmp" "/bin/sh" "/etc/passwd" "/etc/group")
  "Paths the guix container supplies itself; exposing the host's copy over them fails.")

(defparameter *dump-idle-seconds* 600
  "Seconds without a request, after one, before the controller dumps the idle image.")

(defclass worker-client ()
  ((cwd :initarg :cwd :initform nil :accessor worker-cwd)
   (request-fn :initarg :request-fn :initform nil :reader worker-request-fn)
   (process :initform nil :accessor worker-process)
   (mask-dir :initform nil :accessor worker-mask-dir)
   (next-id :initform 0 :accessor worker-next-id)
   (pending :initform (make-hash-table) :reader worker-pending)
   (lock :initform (bt:make-lock "cl-ag-worker") :reader worker-lock)
   (dump-lock :initform (bt:make-lock "cl-ag-worker-dump") :reader worker-dump-lock)
   (active-at :initform 0 :accessor worker-active-at)
   (dump-due :initform nil :accessor worker-dump-due))
  (:documentation "Manages the project's one secret-free SBCL image running `cl-ag --worker
--stdio`, or its dump, under `guix shell --container --network --nesting`, speaking NDJSON over
its standard streams. Requests from every session run concurrently: a reader thread hands each
reply to the request with its id and serves the image's calls to the controller. PENDING maps
request ids to (REPLY . PROCESS). DUMP-LOCK is held while the image dumps, so no request is sent
then. ACTIVE-AT is the universal time of the last request sent or finished, and DUMP-DUE is true
after a request since the last dump. REQUEST-FN, when set, answers each request frame in place
of an image."))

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

(defun nesting-shares ()
  "Return the directories `guix shell --nesting` shares writable, computed as Guix's
nesting-mappings does: its cache directory and the user's profile and inferior GC-root
directories. READ-ONLY-EXPOSES mounts their parents read-only over them, so the container command
shares them again after the exposes."
  (let ((profiles (format nil "~a/profiles/per-user/~a"
                          (or (uiop:getenvp "GUIX_STATE_DIRECTORY") "/var/guix")
                          (or (uiop:getenvp "USER") (uiop:getenvp "LOGNAME")
                              (posix:passwd-name (posix:getpwuid (posix:getuid)))))))
    (list (format nil "~a/guix" (or (uiop:getenvp "XDG_CACHE_HOME")
                                    (format nil "~a/.cache" (posix:getenv "HOME"))))
          (format nil "~a/profiles" profiles)
          (format nil "~a/inferiors" profiles))))

(defparameter *read-only-exposes* '("/var" "/usr" "/lib" "/lib64" "/etc/ssl" "/etc/pki")
  "Host paths exposed read-only to the image besides the home directory and the path variables'
directories: /var with the Guix profiles and state, the distribution's programs and libraries,
and CA certificates.")

(defparameter *path-variable-scanner* (re:create-scanner "(?:PATH|DIRS)$|^GUIX_PROFILE$")
  "Pattern matching the names of environment variables whose entries are exposed to the image.")

(defun read-only-exposes (&optional (environment (scrubbed-child-environment)))
  "Return (SOURCE . TARGET) read-only mounts, sorted by TARGET: the home directory,
*READ-ONLY-EXPOSES*, and every absolute entry of ENVIRONMENT's path variables. SOURCE is the
entry's resolved path and TARGET the path as named. An entry stat refuses, one in the store
(--nesting mounts it), one holding a path the container supplies itself, or one under another
mount is left out."
  (let ((candidates nil) (kept nil))
    (flet ((consider (path)
             "Add PATH as a candidate unless it is left out."
             (let ((target (fs:resolve-path path)))
               (unless (or (handler-case (progn (posix:stat target) nil)
                             (posix:syscall-error () t))
                           (uiop:string-prefix-p "/gnu/store/" target)
                           (some (lambda (c) (or (string= c target)
                                                 (uiop:string-prefix-p
                                                  (concatenate 'string (string-right-trim "/" target) "/") c)))
                                 *guix-container-paths*))
                 (pushnew (cons (fs:realpath-resolve target) target) candidates :test #'equal)))))
      (consider (posix:getenv "HOME"))
      (mapc #'consider *read-only-exposes*)
      (dolist (entry environment)
        (let ((eq-pos (position #\= entry)))
          (when (and eq-pos (re:scan *path-variable-scanner* entry :end eq-pos))
            (dolist (item (uiop:split-string (subseq entry (1+ eq-pos)) :separator ":"))
              (when (uiop:string-prefix-p "/" item)
                (consider item)))))))
    (dolist (expose (sort candidates #'string< :key #'cdr) (nreverse kept))
      (unless (some (lambda (k) (uiop:string-prefix-p (concatenate 'string (cdr k) "/") (cdr expose)))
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

(defun worker-dump-path (state-dir)
  "Return the path of the image dump in STATE-DIR."
  (format nil "~a/image.dump" state-dir))

(defun worker-container-command (cwd state-dir &key mask-dir load-path dump)
  "Build (VALUES PROGRAM ARGS) launching cl-ag --worker, or the executable DUMP in its place,
under `guix shell --container --network --nesting`. Exposes READ-ONLY-EXPOSES read-only,
shares again after them what --nesting shares writable (NESTING-SHARES), shares
CWD and STATE-DIR writable and preserves the environment. Exposes the controller's cl-ag sources,
which UPDATE-IMAGE-CODE loads into an image built from others. With MASK-DIR
(holding an empty `file`), masks the project's .env files. .git/hooks and .git/config are
mounted read-only."
  (let ((resolved-cwd (fs:realpath-resolve cwd))
        (guix-dir (or load-path (uiop:getenvp "CL_AG_GUIX_LOAD_PATH"))))
    (flet ((expose (source target)
             "Format a read-only guix shell mount of SOURCE at TARGET."
             (format nil "--expose=~a=~a" source target)))
      (values
       "guix"
       (append
        (list "shell" "--container" "--network" "--nesting" "--no-cwd")
        (when guix-dir (list (format nil "--load-path=~a" guix-dir)))
        (list "cl-ag" "--preserve=^")
        (loop for (source . target) in (read-only-exposes) collect (expose source target))
        (let ((source cl-ag-worker:*source-directory*))
          (when source (list (expose source source))))
        (loop for dir in (nesting-shares) collect (format nil "--share=~a=~a" dir dir))
        (list (format nil "--share=~a=~a" resolved-cwd resolved-cwd)
              (format nil "--share=~a=~a" state-dir state-dir))
        (loop for sub in '(".git/hooks" ".git/config")
              for path = (format nil "~a/~a" resolved-cwd sub)
              when (probe-file path)
                collect (expose path path))
        (when mask-dir
          (loop for path in (project-env-files resolved-cwd)
                collect (expose (format nil "~a/file" mask-dir) path)))
        (list "--" (or dump "cl-ag") "--worker" "--stdio" "--cwd" resolved-cwd
              "--state-dir" state-dir))))))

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
directory."
  (cons (format nil "TMPDIR=~a/spill" state-dir)
        (remove-if (lambda (e) (uiop:string-prefix-p "TMPDIR=" e))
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
      (:ok (values (json:parse line :max-string-length nil) :ok))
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
      (ignore-errors (posix:rmdir mask))
      (setf (worker-mask-dir client) nil))))

(defun source-files (source)
  "Return the cl-ag source files under directory SOURCE in the order its cl-ag.asd loads them."
  (let ((system (with-open-file (in (format nil "~a/cl-ag.asd" source))
                  (with-standard-io-syntax
                    (let ((*read-eval* nil))
                      (read in))))))
    (loop for (nil name) in (getf (cddr system) :components)
          collect (format nil "~a/src/~a.lisp" source name))))

(defun image-code-update-form (source)
  "Return a form that loads the cl-ag sources under SOURCE into a running image, in cl-ag.asd's
order with warnings muffled, and records SOURCE as the image's code."
  `(progn
     (handler-bind ((warning #'muffle-warning))
       (dolist (file ',(source-files source))
         (load file)))
     (setf (symbol-value (intern "*SOURCE-DIRECTORY*" "CL-AG-WORKER")) ,source)
     t))

(defun update-image-code (proc state-dir)
  "Load the controller's cl-ag sources into the ready image PROC, keeping its state, then dump it
to STATE-DIR's image.dump, which ends PROC, so that its request loop runs the new code too.
Returns :DUMPED, :KEPT when loading failed and PROC runs on unchanged, or :FAILED when the dump
failed and PROC has exited; writes why to standard error unless :DUMPED."
  (let ((dump (worker-dump-path state-dir))
        (deadline (+ (get-internal-real-time) (* 600 internal-time-units-per-second))))
    (flet ((give-up (status format-control &rest arguments)
             "Report FORMAT-CONTROL with ARGUMENTS on standard error and return STATUS."
             (apply #'format *error-output* format-control arguments)
             (finish-output *error-output*)
             status))
      (worker-send-json proc (json-object "op" "eval" "id" 0
                                          "code" (with-standard-io-syntax
                                                   (prin1-to-string
                                                    (image-code-update-form
                                                     cl-ag-worker:*source-directory*)))))
      (let ((result (loop for frame = (handler-case (worker-read-json proc :deadline deadline)
                                        (cl-ag-error () nil))
                          while (hash-table-p frame)
                          when (and (equal "result" (gethash "type" frame)) (eql 0 (gethash "id" frame)))
                            return frame)))
        (if (not (and result (gethash "ok" result)))
            (give-up :kept "Loading ~a into the image failed; it keeps its code: ~a~%"
                     cl-ag-worker:*source-directory* (and result (gethash "error" result)))
            (progn
              (worker-send-json proc (json-object "op" "dump" "id" 0
                                                  "path" (format nil "~a.new" dump)))
              (sb-ext:process-wait proc)
              (if (and (zerop (sb-ext:process-exit-code proc)) (probe-file (format nil "~a.new" dump)))
                  (progn (posix:rename (format nil "~a.new" dump) dump) :dumped)
                  (give-up :failed "The image loaded ~a but its dump failed; starting it again.~%"
                           cl-ag-worker:*source-directory*))))))))

(defun start-image (client cwd state-dir &optional dump (update t))
  "Start CLIENT's image for project CWD, from the executable DUMP when given, and wait for it to
be ready. With UPDATE, an image whose code came from other sources than the controller's gets
them loaded by UPDATE-IMAGE-CODE and starts again from the dump that writes. Returns :OK, with
its reader thread started, or the failure status after stopping it."
  (let ((log (format nil "~a/worker.log" state-dir))
        (mask-dir (setf (worker-mask-dir client) (make-mask-dir))))
    (multiple-value-bind (program args)
        (worker-container-command cwd state-dir :mask-dir mask-dir :dump dump)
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
          (cond ((and (eq status :ok) (equal (gethash "type" ready) "ready"))
                 (case (if (and update cl-ag-worker:*source-directory*
                                (not (equal cl-ag-worker:*source-directory* (gethash "source" ready))))
                           (update-image-code new-proc state-dir)
                           :current)
                   (:dumped
                    (worker-kill-process-unlocked client)
                    (start-image client cwd state-dir (worker-dump-path state-dir) nil))
                   (:failed
                    (worker-kill-process-unlocked client)
                    :not-updated)
                   (t
                    (bt:make-thread (lambda () (worker-read-loop client new-proc))
                                    :name "cl-ag-worker-reader")
                    :ok)))
                (t
                 (worker-kill-process-unlocked client)
                 (if (eq status :ok) :not-ready status))))))))

(defun ensure-worker-started (client)
  "Start the sandboxed SBCL worker process if not currently alive, cleaning up any dead process.
It starts from the project's dump when one exists, and as a fresh image when there is none or
the dump does not start. Signals CL-AG-ERROR when Guix is unavailable, since the worker has no
other sandbox."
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
             (dump (worker-dump-path state-dir)))
        (unless (and (probe-file dump)
                     (let ((status (start-image client cwd state-dir dump)))
                       (or (eq status :ok)
                           (progn (format *error-output* "The dump ~a did not start (~(~a~)); starting a fresh image.~%"
                                          dump status)
                                  (finish-output *error-output*)
                                  nil))))
          (let ((status (start-image client cwd state-dir)))
            (unless (eq status :ok)
              (error 'cl-ag-error
                     :format-control "Lisp image failed to start (~(~a~)); see ~a/worker.log."
                     :format-arguments (list status state-dir))))))))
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
             do (let ((frame (ignore-errors (json:parse line :max-string-length nil))))
                  (when (hash-table-p frame)
                    (cond ((equal (gethash "type" frame) "call")
                           (bt:make-thread
                            (lambda ()
                              (ignore-errors
                                (worker-write client (image-call-reply frame (worker-cwd client))))
                              (when (equal (gethash "name" frame) "dump")
                                (loop until (bt:with-lock-held ((worker-lock client))
                                              (zerop (hash-table-count (worker-pending client))))
                                      do (sleep 0.1))
                                (worker-dump-logged client)))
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
    (setf (worker-active-at client) (get-universal-time))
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
  "Send REQUEST, a JSON object, to CLIENT's image, starting it when needed and waiting while it
dumps, and wait for the reply with the id it is given. Returns (VALUES FRAME STATUS ID) as
WORKER-AWAIT does. With REQUEST-FN set, that function's result is the reply."
  (when (worker-request-fn client)
    (return-from worker-exchange (values (funcall (worker-request-fn client) request) :ok nil)))
  (let ((id (bt:with-lock-held ((worker-dump-lock client))
              (bt:with-lock-held ((worker-lock client))
                (let ((proc (ensure-worker-started client))
                      (id (incf (worker-next-id client))))
                  (setf (gethash "id" request) id
                        (gethash id (worker-pending client)) (cons nil proc)
                        (worker-active-at client) (get-universal-time)
                        (worker-dump-due client) t)
                  (worker-send-json proc request)
                  id)))))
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

(defun worker-dump (client &key (restart t))
  "Dump CLIENT's running image to image.dump in its state directory, holding DUMP-LOCK so no
request is sent meanwhile. The image stops Slynk and its evaluation threads, whose requests
fail, and saves itself, which ends its process; it also ends when the save fails. With RESTART
the image then starts again, from the dump when one exists. Returns NIL, or the reason no dump
was written."
  (bt:with-lock-held ((worker-dump-lock client))
    (let ((proc nil) (id nil) (path nil))
      (bt:with-lock-held ((worker-lock client))
        (setf proc (worker-process client)
              (worker-dump-due client) nil)
        (when (and proc (sb-ext:process-alive-p proc))
          (setf path (worker-dump-path (worker-state-directory (or (worker-cwd client) (fs:cwd))))
                id (incf (worker-next-id client))
                (gethash id (worker-pending client)) (cons nil proc))
          (worker-send-json proc (json-object "op" "dump" "id" id
                                              "path" (format nil "~a.new" path)))))
      (if (null id)
          "The image is not running."
          (let ((frame (handler-case (worker-await client id)
                         (cl-ag-error () nil))))
            (bt:with-lock-held ((worker-lock client))
              (sb-ext:process-wait proc)
              (let* ((code (sb-ext:process-exit-code proc))
                     (new (format nil "~a.new" path))
                     (saved (and (null frame) (zerop code) (probe-file new))))
                (when (eq proc (worker-process client))
                  (worker-kill-process-unlocked client))
                (when saved
                  (posix:rename new path))
                (when restart
                  (ensure-worker-started client))
                (cond (frame (gethash "error" frame))
                      ((not saved)
                       (format nil "The image exited with code ~d without writing a dump." code))))))))))

(defun worker-dump-logged (client)
  "Run WORKER-DUMP on CLIENT, writing why it failed, if it did, to standard error."
  (let ((reason (handler-case (worker-dump client)
                  (error (condition) (princ-to-string condition)))))
    (when reason
      (format *error-output* "Image dump failed: ~a~%" reason)
      (finish-output *error-output*))))

(defun worker-idle-p (client)
  "Return true when CLIENT's image has had a request since its last dump, none is running, and
none for *DUMP-IDLE-SECONDS*."
  (bt:with-lock-held ((worker-lock client))
    (and (worker-dump-due client)
         (zerop (hash-table-count (worker-pending client)))
         (>= (- (get-universal-time) (worker-active-at client)) *dump-idle-seconds*))))

(defun dump-when-idle (client &optional stop-fn)
  "Check every 10 seconds, until STOP-FN returns true, whether CLIENT's image is idle, and dump it
when it is."
  (loop until (and stop-fn (funcall stop-fn))
        do (sleep 10)
           (when (and (not (and stop-fn (funcall stop-fn)))
                      (worker-idle-p client))
             (worker-dump-logged client))))

(defun format-worker-frame (frame)
  "Format a decoded worker NDJSON result FRAME into (VALUES TEXT OK-P IMAGES DIFF CHANGE), where
CHANGE is the plist (:OLD-TEXT :NEW-TEXT) a write or edit tool reported, or NIL."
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
                                        :data (gethash "data" img)))))
          (rendered (format nil "~{~a~^~%~}" (nreverse parts))))
      (multiple-value-bind (inline extra-trunc extra-spill)
          (truncate-utf8-with-spill "cl-ag-lisp" rendered
                                    :max-bytes (if (and truncated (plusp (length spill)))
                                                   (+ *max-inline-bytes* 512)
                                                   *max-inline-bytes*)
                                    :max-lines (if (and truncated (plusp (length spill)))
                                                   (+ *max-inline-lines* 5)
                                                   *max-inline-lines*)
                                    :collapse-boilerplate nil)
        (when extra-trunc
          (setf rendered (if extra-spill
                             (format nil "~a~%[Output truncated; full output saved to ~a]" inline extra-spill)
                             inline))))
      (values rendered ok images diff
              (let ((new (gethash "newText" frame))
                    (old (gethash "oldText" frame)))
                (when (stringp new)
                  (list :old-text (and (stringp old) old) :new-text new)))))))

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

(defun worker-eval (client code &key (timeout 60) session)
  "Evaluate Common Lisp CODE in CLIENT's image with *SESSION-ID* bound to SESSION there.
TIMEOUT is capped at *MAX-EVAL-TIMEOUT* seconds. Returns (VALUES TEXT OK-P IMAGES DIFF)."
  (setf timeout (min timeout *max-eval-timeout*))
  (worker-run client
              (json-object "op" "eval" "code" code "timeout" timeout "session" session)
              timeout))

(defun worker-tool (client name arguments)
  "Run structured file tool NAME with JSON ARGUMENTS through DISPATCH-TOOL in CLIENT's image.
Returns (VALUES TEXT OK-P IMAGES DIFF CHANGE) as FORMAT-WORKER-FRAME does."
  (worker-run client (json-object "op" "tool" "name" name "arguments" arguments) nil))

(defun worker-context-request (client request)
  "Exchange context REQUEST with CLIENT's image and return the reply frame; signal AGENT-ABORTED
when the turn is cancelled first, and CL-AG-ERROR when the image could not handle REQUEST."
  (multiple-value-bind (frame status id) (worker-exchange client request :check-cancel t)
    (unless (eq status :ok)
      (worker-forget client id)
      (error 'agent-aborted :format-control "Turn cancelled."))
    (when (equal "protocol-error" (gethash "type" frame))
      (error 'cl-ag-error :format-control "The image could not handle ~a: ~a"
                          :format-arguments (list (gethash "op" request) (gethash "error" frame))))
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
both are judged under the shared permission mode with the global *APPROVER*. dump is answered
with true; the caller dumps the image after sending the reply."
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
                ((equal name "dump") t)
                (t (error 'cl-ag-error :format-control "Unknown controller function: ~a"
                                       :format-arguments (list name))))
              (gethash "ok" reply) t)
      (error (condition)
        (setf (gethash "ok" reply) nil
              (gethash "error" reply) (princ-to-string condition))))
    reply))
