;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *command-executor-fn* nil
  "Optional test hook (LAMBDA (ARGV &KEY CWD ENV TIMEOUT ON-OUTPUT)) returning
(VALUES OUTPUT EXIT-CODE TIMED-OUT-P CANCELLED-P).")

(defvar *command-output-fn* nil
  "Optional dynamic callback (LAMBDA (CHUNK)) receiving live command output chunks.")

(defvar *cancel-flag* nil
  "Optional cons cell (NIL) whose CAR is set to T when the active turn is cancelled.")

(defparameter *scrubbed-env-name-scanner*
  (re:create-scanner
   "(?:^|_)(?:TOKEN|API_KEY|APIKEY|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL|CREDENTIALS|ACCESS_KEY|SESSION_TOKEN)(?:$|_)|^AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)$"
   :case-insensitive-mode t)
  "Pattern matching secret-bearing environment variable names scrubbed from child commands.")

(defun cancelled-p ()
  "Return true when the active turn's cancellation flag has been raised."
  (and (consp *cancel-flag*) (not (null (car *cancel-flag*)))))

(defun secret-env-entry-p (entry)
  "Return true when POSIX env string ENTRY (NAME=VALUE) holds a secret variable."
  (let* ((eq-pos (position #\= entry))
         (name (if eq-pos (subseq entry 0 eq-pos) entry)))
    (or (string= name *gateway-key-variable*)
        (not (null (re:scan *scrubbed-env-name-scanner* name))))))

(defun scrubbed-child-environment ()
  "Return the POSIX environment list with agent gateway and secret credentials, and the MCP
servers' token variables, removed."
  (let ((tokens (mcp-token-variables)))
    (remove-if (lambda (entry)
                 (or (secret-env-entry-p entry)
                     (member (subseq entry 0 (or (position #\= entry) (length entry)))
                             tokens :test #'string=)))
               (sb-ext:posix-environ))))

(defun drain-stream-chunk (stream)
  "Read all currently available characters from STREAM without blocking and return a string."
  (let ((buf (make-string-output-stream)))
    (loop for ch = (read-char-no-hang stream nil :eof)
          while (characterp ch)
          do (write-char ch buf))
    (get-output-stream-string buf)))

(defun run-process-supervised (argv &key cwd (timeout 120) (on-output *command-output-fn*))
  "Execute ARGV directly without a shell in CWD with scrubbed env, TIMEOUT, cancel, and live streaming.
Returns (VALUES OUTPUT EXIT-CODE TIMED-OUT-P CANCELLED-P)."
  (let ((env (scrubbed-child-environment))
        (dir (or cwd (fs:cwd))))
    (if *command-executor-fn*
        (multiple-value-bind (output code timed-out cancelled)
            (funcall *command-executor-fn* argv :cwd dir :env env :timeout timeout)
          (when (and on-output (stringp output) (plusp (length output)))
            (ignore-errors (funcall on-output output)))
          (values output code timed-out cancelled))
        (let* ((out (make-string-output-stream))
               (proc (sb-ext:run-program (first argv) (rest argv)
                                         :search t
                                         :directory (uiop:ensure-directory-pathname dir)
                                         :environment env
                                         :external-format '(:utf-8 :replacement #\?)
                                         :input nil
                                         :output :stream
                                         :error :output
                                         :wait nil))
               (proc-stream (sb-ext:process-output proc))
               (deadline (+ (get-internal-real-time)
                            (* (max 1 timeout) internal-time-units-per-second)))
               (timed-out nil)
               (cancelled nil))
          (flet ((pump ()
                   "Read available child output into OUT and forward non-empty chunks to ON-OUTPUT."
                   (when (and proc-stream (open-stream-p proc-stream))
                     (let ((chunk (handler-case (drain-stream-chunk proc-stream)
                                    (error () ""))))
                       (when (plusp (length chunk))
                         (write-string chunk out)
                         (when on-output
                           (ignore-errors (funcall on-output chunk))))
                       (plusp (length chunk))))))
            (unwind-protect
                 (progn
                   (loop while (sb-ext:process-alive-p proc)
                         do (let ((read-any (pump)))
                              (cond
                                ((cancelled-p)
                                 (setf cancelled t)
                                 (ignore-errors (sb-ext:process-kill proc 15 :process-group))
                                 (sleep 0.2)
                                 (when (sb-ext:process-alive-p proc)
                                   (ignore-errors (sb-ext:process-kill proc 9 :process-group)))
                                 (return))
                                ((>= (get-internal-real-time) deadline)
                                 (setf timed-out t)
                                 (ignore-errors (sb-ext:process-kill proc 15 :process-group))
                                 (sleep 0.2)
                                 (when (sb-ext:process-alive-p proc)
                                   (ignore-errors (sb-ext:process-kill proc 9 :process-group)))
                                 (return))
                                ((not read-any)
                                 (sleep 0.02)))))
                   (if (or timed-out cancelled)
                       (pump)
                       (let ((drain-deadline
                               (min deadline
                                    (+ (get-internal-real-time)
                                       (round (* 0.3 internal-time-units-per-second))))))
                         (loop while (and proc-stream
                                          (open-stream-p proc-stream)
                                          (not (cancelled-p))
                                          (< (get-internal-real-time) drain-deadline))
                               for ch = (handler-case (read-char-no-hang proc-stream nil :eof)
                                          (error () :eof))
                               do (cond
                                    ((eq ch :eof) (return))
                                    ((characterp ch)
                                     (let ((rest (handler-case (drain-stream-chunk proc-stream)
                                                   (error () "")))
                                           (chunk-buf (make-string-output-stream)))
                                       (write-char ch chunk-buf)
                                       (write-string rest chunk-buf)
                                       (let ((chunk (get-output-stream-string chunk-buf)))
                                         (write-string chunk out)
                                         (when on-output
                                           (ignore-errors (funcall on-output chunk))))))
                                    (t
                                     (sleep 0.01)))))))
              (ignore-errors (sb-ext:process-wait proc))
              (ignore-errors (sb-ext:process-close proc))))
          (let ((code (if (eq (sb-ext:process-status proc) :signaled)
                          (+ 128 (sb-ext:process-exit-code proc))
                          (sb-ext:process-exit-code proc))))
            (values (get-output-stream-string out) code timed-out cancelled))))))

(defun git-repo-summary (cwd)
  "Collect a concise read-only git branch/status summary in CWD for auto-approver context."
  (handler-case
      (multiple-value-bind (output code)
          (run-process-supervised '("git" "status" "--short" "--branch")
                                  :cwd cwd :timeout 5 :on-output nil)
        (if (zerop code)
            (let ((trimmed (string-trim '(#\Newline #\Space) output)))
              (if (> (length trimmed) 1500)
                  (subseq trimmed 0 1500)
                  trimmed))
            ""))
    (error () "")))

(defun host-exit (argv &key cwd (timeout 120) (on-output *command-output-fn*))
  "Run host program ARGV, a list of strings, in CWD on the host, outside the sandbox and
without a shell. Shell interpreters are refused in every mode. In auto mode the call meets
the fixed Data Handling denies and then the site approver, which denies when unsure; with no
approver it is denied. In bypassPermissions it runs unchecked. Signals POLICY-DENIED when
refused, AGENT-ABORTED when cancelled. Returns a plist with :OK, :EXIT-CODE, :TIMED-OUT,
:OUTPUT, :TRUNCATED, :FULL-OUTPUT-PATH and :AUDIT."
  (unless (and (consp argv) (every #'stringp argv) (plusp (length (first argv))))
    (error 'policy-denied :format-control "Host exit needs a nonempty argv list of strings, got ~s."
                          :format-arguments (list argv)))
  (when (shell-command-p argv)
    (error 'policy-denied :format-control "Host exit refuses shell interpreters: ~{~a~^ ~}"
                          :format-arguments (list argv)))
  (let ((dir (fs:resolve-path (or cwd (fs:cwd)))))
    (multiple-value-bind (allowed audit)
        (judge-host-request argv dir
                            :repo-summary (when (and *approver* (not (bypass-permissions-p))
                                                     (not (fixed-deny-reason argv dir)))
                                            (git-repo-summary dir)))
      (unless allowed
        (error 'policy-denied :format-control "Host exit blocked (~a): ~a"
                              :format-arguments (list (getf audit :decision) (getf audit :reason))))
      (multiple-value-bind (raw-output exit-code timed-out cancelled)
          (run-process-supervised argv :cwd dir :timeout timeout :on-output on-output)
        (when cancelled
          (error 'agent-aborted :format-control "Host exit cancelled: ~{~a~^ ~}"
                                :format-arguments (list argv)))
        (multiple-value-bind (inline truncated full-path)
            (truncate-utf8-with-spill "cl-ag-cmd"
                                      (if timed-out
                                          (format nil "~a~%[Command timed out after ~d seconds.]~%"
                                                  raw-output timeout)
                                          raw-output))
          (list :ok (and (not timed-out) (eql 0 exit-code))
                :exit-code exit-code
                :timed-out timed-out
                :output inline
                :truncated truncated
                :full-output-path full-path
                :audit audit))))))
