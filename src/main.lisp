;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defun cli-prompt-approval (title detail &key argv cwd reason)
  "Ask the interactive terminal user to approve a higher-risk command."
  (declare (ignore argv cwd reason))
  (format *error-output* "~%[Approval required] ~a~%~a~%Allow? [y/a(lways)/N]: " title detail)
  (finish-output *error-output*)
  (let ((choice (string-downcase (string-trim '(#\Space #\Tab #\Return)
                                              (read-line *standard-input* nil "")))))
    (cond
      ((member choice '("a" "always") :test #'string=) :allow-always)
      ((member choice '("y" "yes") :test #'string=) :allow-once)
      (t nil))))

(defun run-self-test ()
  "Verify core policy, auto-approver, SSE parser, hooks, and ACP handshake offline."
  (fs:load-policy)
  (assert (eq :allow (classify-command '("git" "status"))))
  (assert (eq :allow (classify-command '("guix" "build" "-L" "."))))
  (assert (eq :deny (classify-command '("cat" "~/.ssh/id_rsa"))))
  (assert (eq :deny (classify-command '("git" "commit" "-m" "x") :read-only t)))
  (assert (eq :ask-human (classify-command '("sudo" "update-host"))))
  (assert (eq :ask-human (classify-command '("git" "push" "--force"))))
  (assert (eq :allow (classify-command '("curl" "https://localhost/v1/models"))))
  (assert (eq :ask-human (classify-command '("curl" "https://example.com/"))))
  (assert (eq :ask-human (classify-command '("curl" "-H" "Authorization: Bearer x" "https://example.com/"))))
  (assert (eq :deny (classify-command '("curl" "-sd" "secret=1" "https://example.com/"))))
  (assert (eq :deny (classify-command '("git" "-c" "core.fsmonitor=sh" "status"))))
  (assert (eq :auto-approve (classify-command '("git" "commit" "-m" "msg"))))
  (let* ((approver (make-instance 'mock-approver
                                  :handler (lambda (req)
                                             (declare (ignore req))
                                             (list :decision :approve :confidence 0.95
                                                   :reason "Mock approved"))))
         (allowed (authorize-command '("git" "commit" "-m" "msg") "/tmp"
                                     :approver approver :read-only nil)))
    (assert allowed))
  (let* ((mock (make-instance 'mock-llm :handler (lambda (msgs &key &allow-other-keys)
                                                   (declare (ignore msgs))
                                                   "42")))
         (val (with-agent-scope (:llm mock)
                (invoke "answer" :return-type 'integer :return-parser #'parse-integer))))
    (assert (= val 42)))
  (let* ((in (make-string-input-stream
              (format nil "~a~%" (json:stringify (json-object "jsonrpc" "2.0" "id" 1 "method" "initialize")))))
         (out (make-string-output-stream)))
    (run-acp-server :input in :output out :synchronous-p t)
    (let ((reply (json:parse (get-output-stream-string out))))
      (assert (eql 1 (json-get reply "result" "protocolVersion")))))
  (format t "PASS: cl-ag self-test.~%")
  t)

(defun parse-cli-args (args)
  "Parse command-line ARGS into a plist of mode and session options."
  (let ((opts (list :mode :repl :model *default-model*
                    :effort *default-reasoning-effort* :plan nil :permission-mode "normal"
                    :cwd (fs:cwd) :prompt nil :resume nil)))
    (loop while args
          for arg = (pop args)
          do (cond
               ((string= arg "--acp") (setf (getf opts :mode) :acp))
               ((string= arg "--worker") (setf (getf opts :mode) :worker))
               ((string= arg "--self-test")
                (unless (eq (getf opts :mode) :worker)
                  (setf (getf opts :mode) :self-test)))
               ((or (string= arg "-p") (string= arg "--prompt"))
                (setf (getf opts :mode) :oneshot
                      (getf opts :prompt) (pop args)))
               ((string= arg "--model") (setf (getf opts :model) (pop args)))
               ((string= arg "--effort") (setf (getf opts :effort) (pop args)))
               ((string= arg "--plan") (setf (getf opts :plan) t))
               ((string= arg "--permission-mode") (setf (getf opts :permission-mode) (pop args)))
               ((string= arg "--cwd") (setf (getf opts :cwd) (pop args)))
               ((string= arg "--resume") (setf (getf opts :resume) (pop args)))
               ((or (string= arg "-h") (string= arg "--help"))
                (setf (getf opts :mode) :help))))
    opts))

(defun print-usage ()
  "Print cl-ag CLI usage summary."
  (format t "Usage: cl-ag [--acp | --worker | --self-test | -p PROMPT] [OPTIONS]~%~
Options:~%~
  --acp                  Run native ACP JSON-RPC 2.0 server over stdio (for agent-shell)~%~
  --worker               Run isolated, subprocess-disabled SBCL evaluator worker~%~
  --self-test            Run offline self-test suite and exit~%~
  -p, --prompt TEXT      Run one prompt non-interactively and print the answer~%~
  --model ID             Select model (default: ~a)~%~
  --effort LEVEL         Select reasoning effort (default: ~a)~%~
  --plan                 Start in read-only plan mode~%~
  --permission-mode MODE Start in normal, plan, auto, or bypassPermissions mode (bypass only with this flag)~%~
  --cwd DIR              Set working directory~%~
  --resume ID            Resume saved session ID~%"
          *default-model* *default-reasoning-effort*))

(defun run-cli-repl (session)
  "Run an interactive terminal REPL loop for SESSION."
  (format t "cl-ag (~a, effort=~a, mode=~a, cwd=~a). Type /quit to exit.~%"
          (session-model session) (session-reasoning-effort session)
          (session-mode session) (session-cwd session))
  (loop
    (format t "~%λ> ")
    (finish-output)
    (let ((line (read-line *standard-input* nil :eof)))
      (when (or (eq line :eof) (string= (string-trim '(#\Space #\Tab) line) "/quit"))
        (return))
      (let ((trimmed (string-trim '(#\Space #\Tab) line)))
        (when (plusp (length trimmed))
          (cond
            ((string= trimmed "/plan")
             (let ((next (if (string= (session-mode session) "plan") "normal" "plan")))
               (setf (session-mode session) next)
               (format t "Mode: ~a~%" next)))
            ((uiop:string-prefix-p "/model " trimmed)
             (setf (session-model session) (string-trim '(#\Space #\Tab) (subseq trimmed 7)))
             (format t "Model: ~a~%" (session-model session)))
            ((uiop:string-prefix-p "/effort " trimmed)
             (let ((effort (string-downcase (string-trim '(#\Space #\Tab) (subseq trimmed 8)))))
               (if (valid-reasoning-effort-p effort)
                   (progn
                     (setf (session-reasoning-effort session) effort)
                     (format t "Effort: ~a~%" effort))
                   (format t "Unsupported effort ~a. Choose one of: ~{~a~^, ~}.~%"
                           effort (mapcar #'first *reasoning-effort-levels*)))))
            ((or (string= trimmed "/compact")
                 (uiop:string-prefix-p "/compact " trimmed))
             (let ((instructions (if (> (length trimmed) 8)
                                     (string-trim '(#\Space #\Tab) (subseq trimmed 8))
                                     nil)))
               (handler-case
                   (multiple-value-bind (compacted info)
                       (compact-session session :instructions instructions)
                     (format t "~a~%" (if compacted (format nil "Compacted: ~a" info) info)))
                 (error (c)
                   (format *error-output* "~%Compaction error: ~a~%" c)))))
            ((or (string= trimmed "/autocompact")
                 (uiop:string-prefix-p "/autocompact " trimmed))
             (let ((arg (if (> (length trimmed) 12) (subseq trimmed 12) "")))
               (format t "Autocompact: ~a~%"
                       (if (apply-autocompact-setting session arg) "on" "off"))))
            ((or (string= trimmed "/usage")
                 (uiop:string-prefix-p "/usage " trimmed))
             (let ((arg (string-downcase
                         (string-trim '(#\Space #\Tab)
                                      (if (> (length trimmed) 6) (subseq trimmed 6) "")))))
               (format t "~a~%" (if (string= arg "all")
                                    (format-aggregate-usage session)
                                    (format-session-usage session)))))
            (t
             (handler-case
                 (progn
                   (invoke (expand-skill-prompt trimmed (session-cwd session))
                           :session session
                           :on-text-delta (lambda (d) (write-string d) (finish-output)))
                   (terpri)
                   (ignore-errors (session-save session)))
               (error (c)
                 (format *error-output* "~%Error: ~a~%" c))))))))))

(defun apply-cli-permission-mode (mode)
  "Validate MODE, the --permission-mode value, and enable bypassPermissions for this process only
when MODE names it; signal CL-AG-ERROR for unknown modes."
  (when (string= mode "bypassPermissions")
    (setf *bypass-permissions-allowed* t))
  (require-session-mode mode)
  (setf *default-session-mode* mode))

(defun main ()
  "Main executable entrypoint for cl-ag, handling --contain before any extra initialization."
  (when (member "--contain" (rest sb-ext:*posix-argv*) :test #'string=)
    (cl-ag-contain:main))
  (setf *default-reasoning-effort* (or (uiop:getenvp "CL_AG_REASONING_EFFORT") "medium")
        *default-model* (or (uiop:getenvp "CL_AG_MODEL")
                            (and *gateway-name* *default-model*)
                            (getf (first (load-model-specs)) :id)))
  (let ((opts (parse-cli-args (rest sb-ext:*posix-argv*))))
    (ecase (getf opts :mode)
      (:help
       (print-usage)
       (sb-ext:exit :code 0))
      (:worker
       (cl-ag-worker:main))
      (:self-test
       (run-self-test)
       (sb-ext:exit :code 0))
      (:acp
       (fs:load-policy)
       (apply-cli-permission-mode (getf opts :permission-mode))
       (setf *mcp-manager* (load-mcp-config))
       (run-acp-server)
       (sb-ext:exit :code 0))
      ((:oneshot :repl)
       (fs:load-policy)
       (apply-cli-permission-mode (getf opts :permission-mode))
       (let* ((*mcp-manager* (load-mcp-config))
              (*human-approval-fn* (when (eq (getf opts :mode) :repl) #'cli-prompt-approval))
              (session (if (getf opts :resume)
                           (session-load (getf opts :resume))
                           (make-session :cwd (getf opts :cwd)
                                         :model (getf opts :model)
                                         :reasoning-effort (getf opts :effort)
                                         :mode (if (getf opts :plan) "plan" (getf opts :permission-mode)))))
              (*session-allowed-commands* (session-allowed-commands session)))
         (unwind-protect
              (if (eq (getf opts :mode) :oneshot)
                  (progn
                    (invoke (getf opts :prompt)
                            :session session
                            :on-text-delta (lambda (d) (write-string d) (finish-output)))
                    (terpri)
                    (ignore-errors (session-save session)))
                  (run-cli-repl session))
           (when *worker-client*
             (worker-close *worker-client*)))
         (sb-ext:exit :code 0))))))
