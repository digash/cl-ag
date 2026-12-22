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
  ;; Verify pure S-expression wire codec, v1 contract, and offline KB service without live handles
  (assert (equal '(:v 1 :op :status :request "st1")
                 (parse-bounded-sexp (sexp->string '(:v 1 :op :status :request "st1")))))
  (assert (string= "prov:wasInformedBy" (compact-term (expand-term "prov:wasInformedBy"))))
  (let* ((tmp-kb (format nil "/tmp/cl-ag-selftest-kb-~d-~d" (posix:getpid) (random 1000000 (make-random-state t))))
         (kb (kb:open-service tmp-kb :domain "selftest" :use-vg nil))
         (ctx (kb:make-client-context :actor "selftest" :project "p1" :domain "selftest")))
    (unwind-protect
         (let ((rep (kb:status kb ctx :request "st1")))
           (assert (eql 0 (getf (getf rep :data) :seq))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname tmp-kb) :validate t))))
  (format t "PASS: cl-ag self-test.~%")
  t)

(defun parse-cli-args (args)
  "Parse command-line ARGS into a plist of mode and session options."
  (let ((opts (list :mode :repl :model *default-model*
                    :effort *default-reasoning-effort*
                    :cwd (fs:cwd) :prompt nil :resume nil
                    :domain "default" :socket nil :store-dir nil
                    :peer-role nil :peer-host nil :repl-port nil
                    :repl-key nil :peer-origin nil :allow-peers nil
                    :backup-dir nil :export-scope nil)))
    (loop while args
          for arg = (pop args)
          do (cond
               ((string= arg "--acp") (setf (getf opts :mode) :acp))
               ((string= arg "--controller") (setf (getf opts :mode) :controller))
               ((string= arg "--kb") (setf (getf opts :mode) :kb))
               ((string= arg "--kb-backup")
                (setf (getf opts :mode) :kb-backup
                      (getf opts :backup-dir) (pop args)))
               ((string= arg "--kb-export-md")
                (setf (getf opts :mode) :kb-export-md
                      (getf opts :export-scope) (pop args)))
               ((string= arg "--kb-migrate-files")
                (setf (getf opts :mode) :kb-migrate-files))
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
               ((string= arg "--peer-role")
                (let ((r (string-downcase (or (pop args) ""))))
                  (setf (getf opts :peer-role)
                        (cond ((string= r "hub") :hub)
                              ((string= r "device") :device)
                              (t nil)))))
               ((string= arg "--peer-host") (setf (getf opts :peer-host) (pop args)))
               ((string= arg "--repl-port")
                (let ((p (pop args)))
                  (setf (getf opts :repl-port) (and p (parse-integer p :junk-allowed t)))))
               ((string= arg "--repl-key") (setf (getf opts :repl-key) (pop args)))
               ((string= arg "--repl-key-file")
                (let ((p (pop args)))
                  (when (and p (probe-file p))
                    (setf (getf opts :repl-key)
                          (string-trim '(#\Space #\Tab #\Newline #\Return)
                                       (uiop:read-file-string p))))))
               ((string= arg "--peer-origin") (setf (getf opts :peer-origin) (pop args)))
               ((string= arg "--allow-peer")
                (let ((peer (pop args)))
                  (when peer (push peer (getf opts :allow-peers)))))
               ((or (string= arg "-h") (string= arg "--help"))
                (setf (getf opts :mode) :help))))
    opts))

(defun print-usage ()
  "Print cl-ag CLI usage summary."
  (format t "Usage: cl-ag [--acp | --controller | --kill | --worker | --self-test | -p PROMPT] [OPTIONS]~%~
Options:~%~
  --acp                  Speak ACP over stdio (for agent-shell), relayed to the project's~%~
                         controller, which this starts with its Lisp image when none runs~%~
  --controller           Run the project's controller and image until the last client disconnects~%~
                         or --kill arrives (started by --acp)~%~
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
       (let ((log-pkg (find-package :log4cl)))
         (when log-pkg
           (let ((cfg (find-symbol "LOG-CONFIG" log-pkg)))
             (when (and cfg (fboundp cfg))
               (ignore-errors (funcall cfg :warn))))))
       (let* ((store (or (getf opts :store-dir) (kb:user-kb-store-dir)))
              (sock-path (or (getf opts :socket) (kb:user-kb-socket-path)))
              (env-role (sb-ext:posix-getenv "CL_AG_KB_PEER_ROLE"))
              (peer-role (or (getf opts :peer-role)
                             (cond ((and env-role (string-equal env-role "hub")) :hub)
                                   ((and env-role (string-equal env-role "device")) :device)
                                   (t nil))))
              (peer-host (or (getf opts :peer-host) (sb-ext:posix-getenv "CL_AG_KB_PEER_HOST")))
              (env-port (sb-ext:posix-getenv "CL_AG_KB_REPL_PORT"))
              (repl-port (or (getf opts :repl-port)
                             (and env-port (parse-integer env-port :junk-allowed t))
                             (when peer-role 7777)))
              (default-key-file (format nil "~akb-repl.key"
                                        (namestring (uiop:pathname-directory-pathname sock-path))))
              (repl-key (or (getf opts :repl-key)
                            (sb-ext:posix-getenv "CL_AG_KB_REPL_KEY")
                            (when (probe-file default-key-file)
                              (string-trim '(#\Space #\Tab #\Newline #\Return)
                                           (uiop:read-file-string default-key-file)))))
              (peer-origin (or (getf opts :peer-origin) (sb-ext:posix-getenv "CL_AG_KB_PEER_ORIGIN")))
              (env-peers (sb-ext:posix-getenv "CL_AG_KB_ALLOW_PEERS"))
              (peers (or (nreverse (getf opts :allow-peers))
                         (when (and env-peers (plusp (length env-peers)))
                           (remove-if (lambda (s) (zerop (length s)))
                                      (uiop:split-string env-peers :separator '(#\,))))))
              (kb (kb:open-service store
                                   :domain (getf opts :domain)
                                   :peer-role peer-role
                                   :origin-name peer-origin
                                   :peer-host peer-host
                                   :replication-port repl-port
                                   :replication-key repl-key
                                   :peers peers))
              (sock (kb:start-socket-server kb :socket-path sock-path)))
         (format t "cl-ag KB service (VivaceGraph + S-expr socket) listening on ~a (domain=~a, store=~a~@[, peer=~(~a~)~]~@[:~d~])~%"
                 sock (kb:service-domain kb) store peer-role (when peer-role repl-port))
         (finish-output)
         (let ((stop-requested nil)
               (srv-thread (kb:service-server-thread kb)))
           (flet ((request-stop (&rest args)
                    (declare (ignore args))
                    (setf stop-requested t)))
             (sb-sys:enable-interrupt sb-unix:sigterm #'request-stop)
             (sb-sys:enable-interrupt sb-unix:sigint #'request-stop))
           (unwind-protect
                (loop until stop-requested
                      while (and srv-thread (bt:thread-alive-p srv-thread))
                      do (sleep 0.2))
             (kb:close-service kb)
             (when (and srv-thread (bt:thread-alive-p srv-thread))
               (ignore-errors (sb-thread:join-thread srv-thread :timeout 2))))))
       (sb-ext:exit :code 0))
      (:kb-backup
       (let* ((sock (or (getf opts :socket) (kb:user-kb-socket-path)))
              (dir (getf opts :backup-dir))
              (req (list :v 1 :op :backup
                         :request (format nil "cli-backup-~d" (get-universal-time))
                         :data (list :backup-dir dir)))
              (rep (kb:socket-call sock req)))
         (write-sexp rep *standard-output*)
         (terpri)
         (finish-output)
         (sb-ext:exit :code (if (getf rep :error) 1 0))))
      (:kb-export-md
       (let* ((sock (or (getf opts :socket) (kb:user-kb-socket-path)))
              (scope (or (getf opts :export-scope) "global"))
              (ctx (kb:make-client-context :actor "cli" :project "default" :domain (getf opts :domain)
                                           :allowed-projects '(:all) :visibility :domain
                                           :provider-disclosable t :for-provider t :origin "cli")))
         (write-string (export-knowledge-markdown sock ctx scope))
         (finish-output)
         (sb-ext:exit :code 0)))
      (:kb-migrate-files
       (let* ((sock (or (getf opts :socket) (kb:user-kb-socket-path)))
              (ctx (kb:make-client-context :actor "cli-migrate" :project "default" :domain (getf opts :domain)
                                           :allowed-projects '(:all) :visibility :domain
                                           :provider-disclosable t :origin "cli-migrate"))
              (res (migrate-all-knowledge-files sock ctx)))
         (write-sexp res *standard-output*)
         (terpri)
         (finish-output)
         (sb-ext:exit :code (if (getf res :errors) 1 0))))
      ((:oneshot :repl)
       (sb-ext:exit :code (if (run-cli-client opts) 0 1))))))
