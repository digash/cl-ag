;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defun run-self-test ()
  "Verify the fixed denies, host-exit judging, SSE parser, hooks, and ACP handshake offline."
  (fs:load-policy)
  (assert (fixed-deny-reason '("cat" "~/.ssh/id_rsa")))
  (assert (fixed-deny-reason '("curl" "-sd" "secret=1" "https://example.com/")))
  (assert (null (fixed-deny-reason '("git" "commit" "-m" "msg"))))
  (assert (shell-command-p '("env" "sh" "-c" "true")))
  (let ((*permission-mode* "auto"))
    (assert (judge-host-request '("git" "commit" "-m" "msg") "/tmp"
                                :approver (make-instance 'mock-approver
                                                         :handler (lambda (req)
                                                                    (declare (ignore req))
                                                                    (list :decision :approve)))))
    (assert (not (judge-host-request '("git" "commit" "-m" "msg") "/tmp" :approver nil))))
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
                    :effort *default-reasoning-effort*
                    :cwd (fs:cwd) :prompt nil :resume nil)))
    (loop while args
          for arg = (pop args)
          do (cond
               ((string= arg "--acp") (setf (getf opts :mode) :acp))
               ((string= arg "--controller") (setf (getf opts :mode) :controller))
               ((string= arg "--kill") (setf (getf opts :mode) :kill))
               ((string= arg "--worker") (setf (getf opts :mode) :worker))
               ((string= arg "--self-test")
                (unless (eq (getf opts :mode) :worker)
                  (setf (getf opts :mode) :self-test)))
               ((or (string= arg "-p") (string= arg "--prompt"))
                (setf (getf opts :mode) :oneshot
                      (getf opts :prompt) (pop args)))
               ((string= arg "--model") (setf (getf opts :model) (pop args)))
               ((string= arg "--effort") (setf (getf opts :effort) (pop args)))
               ((string= arg "--cwd") (setf (getf opts :cwd) (pop args)))
               ((string= arg "--resume") (setf (getf opts :resume) (pop args)))
               ((or (string= arg "-h") (string= arg "--help"))
                (setf (getf opts :mode) :help))))
    opts))

(defun print-usage ()
  "Print cl-ag CLI usage summary."
  (format t "Usage: cl-ag [--acp | --controller | --kill | --worker | --self-test | -p PROMPT] [OPTIONS]~%~
Options:~%~
  --acp                  Speak ACP over stdio (for agent-shell), relayed to the project's~%~
                         controller, which this starts with its Lisp image when none runs~%~
  --controller           Run the project's controller and image until killed (started by --acp)~%~
  --kill                 Dump the project's image, then stop it and its controller~%~
  --worker               Run the SBCL evaluator worker (normally inside its Guix container)~%~
  --self-test            Run offline self-test suite and exit~%~
  -p, --prompt TEXT      Run one prompt non-interactively and print the answer~%~
  --model ID             Select model (default: ~a)~%~
  --effort LEVEL         Select reasoning effort (default: ~a)~%~
  --cwd DIR              Set working directory, which is also the project~%~
  --resume ID            Resume saved session ID~%~
Examples:~%~
  cl-ag --acp --cwd ~~/src/project~%~
  cl-ag --kill --cwd ~~/src/project~%"
          *default-model* *default-reasoning-effort*))

(defun run-cli-repl (session)
  "Run an interactive terminal REPL loop for SESSION."
  (format t "cl-ag (~a, effort=~a, mode=~a, cwd=~a). Type /quit to exit.~%"
          (session-model session) (session-reasoning-effort session)
          *permission-mode* (session-cwd session))
  (loop
    (format t "~%λ> ")
    (finish-output)
    (let ((line (read-line *standard-input* nil :eof)))
      (when (or (eq line :eof) (string= (string-trim '(#\Space #\Tab) line) "/quit"))
        (return))
      (let ((trimmed (string-trim '(#\Space #\Tab) line)))
        (when (plusp (length trimmed))
          (cond
            ((or (string= trimmed "/mode") (uiop:string-prefix-p "/mode " trimmed))
             (let ((mode (string-trim '(#\Space #\Tab) (subseq trimmed 5))))
               (if (or (zerop (length mode)) (member mode *permission-modes* :test #'string=))
                   (format t "Mode: ~a~%" (if (plusp (length mode)) (set-permission-mode mode) *permission-mode*))
                   (format t "Unsupported mode ~a. Choose one of: ~{~a~^, ~}.~%" mode *permission-modes*))))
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
             (record-user-request (session-cwd session) trimmed)
             (handler-case
                 (progn
                   (invoke (expand-skill-prompt trimmed (session-cwd session))
                           :session session
                           :on-text-delta (lambda (d) (write-string d) (finish-output)))
                   (terpri)
                   (ignore-errors (session-save session)))
               (error (c)
                 (format *error-output* "~%Error: ~a~%" c))))))))))

(defun main ()
  "Main executable entrypoint for cl-ag."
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
       (run-relay (getf opts :cwd))
       (sb-ext:exit :code 0))
      (:kill
       (let ((reply (kill-controller (getf opts :cwd))))
         (format t "~a~%"
                 (cond ((null reply) "No controller runs for this project.")
                       ((json-get reply "result" "dumped")
                        "Dumped the image, then stopped it and its controller.")
                       (t (format nil "Stopped the image and its controller without a dump: ~a"
                                  (or (json-get reply "result" "reason")
                                      (json-get reply "error" "message"))))))
         (sb-ext:exit :code (if reply 0 1))))
      (:controller
       (fs:load-policy)
       (setf *mcp-manager* (load-mcp-config))
       (let ((thread (start-controller (getf opts :cwd))))
         (when thread
           (bt:join-thread thread)))
       (sb-ext:exit :code 0))
      ((:oneshot :repl)
       (fs:load-policy)
       (let* ((*mcp-manager* (load-mcp-config))
              (session (if (getf opts :resume)
                           (session-load (getf opts :resume))
                           (make-session :cwd (getf opts :cwd)
                                         :model (getf opts :model)
                                         :reasoning-effort (getf opts :effort)))))
         (unwind-protect
              (if (eq (getf opts :mode) :oneshot)
                  (progn
                    (record-user-request (session-cwd session) (getf opts :prompt))
                    (invoke (getf opts :prompt)
                            :session session
                            :on-text-delta (lambda (d) (write-string d) (finish-output)))
                    (terpri)
                    (ignore-errors (session-save session)))
                  (run-cli-repl session))
           (when *worker-client*
             (worker-close *worker-client*)))
         (sb-ext:exit :code 0))))))
