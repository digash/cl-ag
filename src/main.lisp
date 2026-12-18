;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defun run-self-test ()
  "Verify the fixed denies, host-exit judging, SSE parser, hooks, and ACP handshake offline."
  (fs:load-policy)
  (assert (fixed-deny-reason '("cat" "~/.ssh/id_rsa")))
  (assert (fixed-deny-reason '("curl" "-sd" "secret=1" "https://example.com/")))
  (assert (null (fixed-deny-reason '("git" "commit" "-m" "msg"))))
  (assert (shell-command-p '("/bin/sh" "-c" "true")))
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
  ;; Verify v1 knowledge contract, vocabulary, and offline KB service without leaving live handles
  (assert (string= "prov:wasInformedBy" (compact-term (expand-term "prov:wasInformedBy"))))
  (let ((plan (validate-plan
               "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"Self-test\",\"tasks\":[{\"id\":\"t1\",\"goal\":\"g\",\"requires\":[],\"inputs\":[\"repo1/r1\"],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"investigator\",\"budget\":{\"calls\":2,\"seconds\":30,\"usd\":0.5}}]}")))
    (assert (string= "p1" (getf plan :plan))))
  (let* ((tmp-kb (format nil "/tmp/cl-ag-selftest-kb-~d-~d" (posix:getpid) (random 1000000 (make-random-state t))))
         (kb (open-kb-service tmp-kb :domain "selftest" :use-vg nil))
         (ctx (make-client-context :actor "selftest" :project "p1" :domain "selftest")))
    (unwind-protect
         (let ((rep (kb-handle-request kb (json-object "v" 1 "op" "status" "request" "st1") ctx)))
           (assert (eql 0 (json-get rep "data" "seq"))))
      (close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname tmp-kb) :validate t))))
  (format t "PASS: cl-ag self-test.~%")
  t)

(defun parse-cli-args (args)
  "Parse command-line ARGS into a plist of mode and session options."
  (let ((opts (list :mode :repl :model *default-model*
                    :effort *default-reasoning-effort*
                    :cwd (fs:cwd) :prompt nil :resume nil
                    :domain "default" :socket nil :store-dir nil)))
    (loop while args
          for arg = (pop args)
          do (cond
               ((string= arg "--acp") (setf (getf opts :mode) :acp))
               ((string= arg "--controller") (setf (getf opts :mode) :controller))
               ((string= arg "--kb") (setf (getf opts :mode) :kb))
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
               ((string= arg "--domain") (setf (getf opts :domain) (pop args)))
               ((string= arg "--socket") (setf (getf opts :socket) (pop args)))
               ((string= arg "--store-dir") (setf (getf opts :store-dir) (pop args)))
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
  --kb                   Run the local durable Knowledge Base NDJSON socket service~%~
  --kill                 Dump the project's image, then stop it and its controller~%~
  --worker               Run the SBCL evaluator worker (normally inside its Guix container)~%~
  --self-test            Run offline self-test suite and exit~%~
  -p, --prompt TEXT      Run one prompt non-interactively and print the answer; like the~%~
                         terminal REPL (no mode), a client of the project's controller~%~
  --model ID             Select model (default: ~a)~%~
  --effort LEVEL         Select reasoning effort (default: ~a)~%~
  --cwd DIR              Set working directory, which is also the project~%~
  --resume ID            Resume saved session ID~%~
Examples:~%~
  cl-ag --acp --cwd ~~/src/project~%~
  cl-ag --kill --cwd ~~/src/project~%"
          *default-model* *default-reasoning-effort*))

(defun cli-send (stream id method params)
  "Write a JSON-RPC 2.0 line calling METHOD with PARAMS to STREAM: a request when ID is non-NIL,
otherwise a notification."
  (write-line (json:stringify (if id
                                  (json-object "jsonrpc" "2.0" "id" id "method" method "params" params)
                                  (json-object "jsonrpc" "2.0" "method" method "params" params)))
              stream)
  (finish-output stream))

(defun cli-request (stream id method params)
  "Send request ID calling METHOD with PARAMS over STREAM and return its reply, printing the
agent message text and tool call titles of the session updates that arrive first. Ctrl-C sends
session/cancel for the session named in PARAMS."
  (cli-send stream id method params)
  (loop
    (let ((frame (handler-case (json:parse (or (read-line stream nil)
                                                (error 'cl-ag-error
                                                       :format-control "The controller closed the connection."))
                                            :max-string-length nil)
                   (sb-sys:interactive-interrupt ()
                     (cli-send stream nil "session/cancel"
                               (json-object "sessionId" (gethash "sessionId" params)))
                     nil))))
      (when frame
        (let ((update (json-get frame "params" "update")))
          (cond ((eql id (gethash "id" frame))
                 (return frame))
                ((equal "agent_message_chunk" (json-get update "sessionUpdate"))
                 (write-string (or (json-get update "content" "text") ""))
                 (finish-output))
                ((and (equal "tool_call" (json-get update "sessionUpdate"))
                      (not (equal "think" (json-get update "kind"))))
                 (format t "~&[~a]~%" (json-get update "title"))
                 (finish-output))))))))

(defun run-cli-client (opts)
  "Run the terminal REPL, or the one prompt of -p, per parsed OPTS as an ACP client of the
project's controller, starting the controller when none runs. Returns true unless the session
could not be opened."
  (let* ((cwd (fs:realpath-resolve (getf opts :cwd)))
         (socket (open-controller cwd))
         (stream (socket-stream socket))
         (ids 0))
    (flet ((call (method &rest params)
             (let ((reply (cli-request stream (incf ids) method (apply #'json-object params))))
               (when (gethash "error" reply)
                 (format *error-output* "~&Error: ~a~%" (json-get reply "error" "message")))
               (gethash "result" reply))))
      (unwind-protect
           (progn
             (call "initialize" "protocolVersion" 1)
             (let ((sid (json-get (if (getf opts :resume)
                                      (call "session/resume" "sessionId" (getf opts :resume) "cwd" cwd)
                                      (call "session/new" "cwd" cwd))
                                  "sessionId")))
               (when sid
                 (unless (getf opts :resume)
                   (call "session/set_model" "sessionId" sid "modelId" (getf opts :model))
                   (call "session/set_config_option" "sessionId" sid
                         "configId" "thought_level" "value" (getf opts :effort)))
                 (flet ((prompt (text)
                          (call "session/prompt" "sessionId" sid
                                "prompt" (vector (json-object "type" "text" "text" text)))
                          (fresh-line)))
                   (if (eq (getf opts :mode) :oneshot)
                       (prompt (getf opts :prompt))
                       (progn
                         (format t "cl-ag (session ~a, cwd=~a). Type /quit to exit, /help for commands.~%"
                                 sid cwd)
                         (loop
                           (format t "~%λ> ")
                           (finish-output)
                           (let ((line (string-trim '(#\Space #\Tab) (or (read-line *standard-input* nil) "/quit"))))
                             (cond ((string= line "/quit") (return))
                                   ((plusp (length line)) (prompt line))))))))
                 t)))
        (ignore-errors (close stream))
        (ignore-errors (sb-bsd-sockets:socket-close socket))))))

(defun main ()
  "Main executable entrypoint for cl-ag."
  (setf *default-reasoning-effort* (or (uiop:getenvp "CL_AG_REASONING_EFFORT")
                                       *default-reasoning-effort*
                                       "medium")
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
      (:kb
       (let* ((store (or (getf opts :store-dir)
                         (format nil "~a/kb" (worker-state-directory (fs:realpath-resolve (getf opts :cwd))))))
              (kb (open-kb-service store :domain (getf opts :domain)))
              (sock (start-kb-socket-server kb :socket-path (getf opts :socket))))
         (format t "cl-ag KB service listening on ~a (domain=~a, store=~a)~%" sock (kb-domain kb) store)
         (finish-output)
         (unwind-protect
              (when (kb-server-thread kb)
                (bt:join-thread (kb-server-thread kb)))
           (close-kb-service kb)))
       (sb-ext:exit :code 0))
      ((:oneshot :repl)
       (sb-ext:exit :code (if (run-cli-client opts) 0 1))))))
