;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defclass acp-server ()
  ((input :initarg :input :reader acp-input)
   (output :initarg :output :reader acp-output)
   (write-lock :initform (bt:make-lock "cl-ag-acp-write") :reader acp-write-lock)
   (state-lock :initform (bt:make-lock "cl-ag-acp-state") :reader acp-state-lock)
   (sessions :initform (make-hash-table :test #'equal) :reader acp-sessions)
   (deleted-sessions :initform (make-hash-table :test #'equal) :reader acp-deleted-sessions)
   (active-turns :initform (make-hash-table :test #'equal) :reader acp-active-turns)
   (steering-queues :initform (make-hash-table :test #'equal) :reader acp-steering-queues)
   (cancel-flags :initform (make-hash-table :test #'equal) :reader acp-cancel-flags)
   (llm-factory :initarg :llm-factory :initform nil :reader acp-llm-factory)
   (synchronous-p :initarg :synchronous-p :initform nil :reader acp-synchronous-p))
  (:documentation "Native SBCL Agent Client Protocol (ACP) JSON-RPC 2.0 server for one client,
over stdio or a controller socket connection."))

(defvar *acp-servers* nil
  "ACP servers this controller is running, one per connected client.")

(defvar *acp-servers-lock* (bt:make-lock "cl-ag-acp-servers")
  "Guards *ACP-SERVERS*.")

(defvar *controller-lock-fd* nil
  "File descriptor holding this process's lock on its project's controller.lock.")

(defvar *controller-state-lock* (bt:make-lock "cl-ag-controller-state")
  "Guards controller client accounting and shutdown state.")

(defvar *controller-clients* 0
  "Number of ACP clients currently connected to this controller.")

(defvar *controller-stopping* nil
  "True once this controller has begun shutting down.")

(defvar *controller-listener* nil
  "Listening local socket of the active controller, or NIL.")

(defvar *controller-socket-file* nil
  "Filesystem path of the active controller's Unix socket, or NIL.")

(defun job-summary->json (summary)
  "Convert a JOB-SUMMARY-PLIST into a JSON object for ACP status responses."
  (json-object
   "jobId" (or (getf summary :job-id) "")
   "parentId" (or (getf summary :parent-id) 'null)
   "workId" (or (getf summary :work-id) "")
   "attemptId" (or (getf summary :attempt-id) "")
   "attemptVersion" (or (getf summary :attempt-version) 1)
   "runId" (or (getf summary :run-id) "")
   "role" (or (getf summary :role) "")
   "mode" (string-downcase (symbol-name (or (getf summary :mode) :read-only)))
   "cwd" (or (getf summary :cwd) "")
   "inputs" (coerce (or (getf summary :inputs) nil) 'vector)
   "checks" (coerce (or (getf summary :checks) nil) 'vector)
   "status" (string-downcase (symbol-name (or (getf summary :status) :pending)))
   "hypothesisTruth" (or (getf summary :hypothesis-truth) "open")
   "result" (or (getf summary :result) "")
   "error" (or (getf summary :error) 'null)
   "createdAt" (or (getf summary :created-at) "")
   "updatedAt" (or (getf summary :updated-at) "")))

(defun acp-write-frame (server object)
  "Write one JSON-RPC 2.0 NDJSON line OBJECT to SERVER's output stream."
  (bt:with-lock-held ((acp-write-lock server))
    (let ((out (acp-output server)))
      (json:stringify object :stream out)
      (terpri out)
      (finish-output out))))

(defun acp-send-result (server id result)
  "Send a JSON-RPC 2.0 success response for request ID."
  (acp-write-frame server (json-object "jsonrpc" "2.0" "id" id "result" result)))

(defun acp-send-error (server id code message)
  "Send a JSON-RPC 2.0 error response for request ID."
  (acp-write-frame server
                   (json-object "jsonrpc" "2.0"
                                "id" id
                                "error" (json-object "code" code "message" message))))

(defun acp-send-update (server session-id update)
  "Emit a session/update notification for SESSION-ID."
  (acp-write-frame server
                   (json-object "jsonrpc" "2.0"
                                "method" "session/update"
                                "params" (json-object "sessionId" session-id
                                                      "update" update))))

(defparameter *acp-mode-specs*
  '(("auto" "Auto"
     "Host-exit and mutating MCP calls meet the fixed denies and the site approver; no human is asked.")
    ("bypassPermissions" "Bypass permissions"
     "Host-exit and MCP calls run unchecked. Applies to every session of this project."))
  "ACP permission mode definitions as (ID NAME DESCRIPTION) triples, one per *PERMISSION-MODES* entry.")

(defun acp-available-modes ()
  "Return the ACP availableModes vector."
  (coerce
   (loop for (id name desc) in *acp-mode-specs*
         collect (json-object "id" id "name" name "description" desc))
   'vector))

(defun acp-available-models ()
  "Return the ACP availableModels vector loaded from models.json."
  (coerce
   (loop for (id . name) in (load-available-models)
         collect (json-object "modelId" id "name" name))
   'vector))

(defun acp-thought-level-options (model-id)
  "Return the ACP select options vector for reasoning effort on MODEL-ID."
  (let ((levels (if (model-reasoning-p model-id)
                    *reasoning-effort-levels*
                    (list (first *reasoning-effort-levels*)))))
    (coerce
     (loop for (value name desc) in levels
           collect (json-object "value" value "name" name "description" desc))
     'vector)))

(defun acp-config-options (session)
  "Build the ACP configOptions vector for SESSION covering model, thought_level, and mode."
  (let* ((model-id (session-model session))
         (reasoning-p (model-reasoning-p model-id))
         (current-effort (if reasoning-p (session-reasoning-effort session) "off"))
         (model-options
           (coerce
            (loop for (id . name) in (load-available-models)
                  collect (json-object "value" id "name" name))
            'vector))
         (mode-options
           (coerce
            (loop for (id name desc) in *acp-mode-specs*
                  collect (json-object "value" id "name" name "description" desc))
            'vector)))
    (vector
     (json-object "type" "select"
                  "id" "model"
                  "category" "model"
                  "name" "Model"
                  "description" "Select the model for this session."
                  "currentValue" model-id
                  "options" model-options)
     (json-object "type" "select"
                  "id" "thought_level"
                  "category" "thought_level"
                  "name" "Effort"
                  "description" "Set the model reasoning effort for this session."
                  "currentValue" current-effort
                  "options" (acp-thought-level-options model-id))
     (json-object "type" "select"
                  "id" "mode"
                  "category" "mode"
                  "name" "Mode"
                  "description" "Select the permission mode shared by every session of this project."
                  "currentValue" *permission-mode*
                  "options" mode-options))))

(defun acp-send-config-options-update (server session)
  "Emit a config_option_update notification with SESSION's current configOptions."
  (acp-send-update server (session-id session)
                   (json-object "sessionUpdate" "config_option_update"
                                "configOptions" (acp-config-options session))))

(defun acp-available-commands (cwd)
  "Return the ACP availableCommands vector covering built-in slash commands and skills."
  (let ((builtins
          (list
           (json-object "name" "mode"
                        "description" "Show or set the permission mode shared by every session of this project."
                        "input" (json-object "hint" "auto|bypassPermissions"))
           (json-object "name" "model"
                        "description" "Switch the active model."
                        "input" (json-object "hint" "<model-id>"))
           (json-object "name" "effort"
                        "description" "Set model reasoning effort."
                        "input" (json-object "hint" "off|minimal|low|medium|high|xhigh"))
           (json-object "name" "compact"
                        "description" "Compact older conversation history into a summary."
                        "input" (json-object "hint" "optional instructions"))
           (json-object "name" "autocompact"
                        "description" "Show or toggle automatic context compaction."
                        "input" (json-object "hint" "on|off|toggle"))
           (json-object "name" "status"
                        "description" "Show session model, effort, mode, messages, and token usage.")
           (json-object "name" "usage"
                        "description" "Show detailed token and context usage for this session or all sessions."
                        "input" (json-object "hint" "optional: all"))
           (json-object "name" "mcp"
                        "description" "List MCP servers and their login state, or log in with OAuth."
                        "input" (json-object "hint" "optional: login NAME|all"))
           (json-object "name" "login"
                        "description" "Sign in with ChatGPT to use the OpenAI models on your ChatGPT plan."
                        "input" (json-object "hint" "openai"))
           (json-object "name" "logout"
                        "description" "Remove the stored ChatGPT sign-in; OpenAI requests use the API key again."
                        "input" (json-object "hint" "openai"))
           (json-object "name" "reset"
                        "description" "Clear this session's conversation and its context in the image.")
           (json-object "name" "help"
                        "description" "List available slash commands.")))
        (skill-commands
          (loop for skill in (load-available-skills cwd)
                collect (json-object "name" (format nil "skill:~a" (getf skill :name))
                                     "description" (getf skill :description)
                                     "input" (json-object "hint" "optional request")))))
    (coerce (append builtins skill-commands) 'vector)))

(defun acp-send-available-commands-update (server session)
  "Emit an available_commands_update notification for SESSION."
  (acp-send-update server (session-id session)
                   (json-object "sessionUpdate" "available_commands_update"
                                "availableCommands" (acp-available-commands (session-cwd session)))))

(defun acp-send-usage-update (server session)
  "Emit a usage_update notification with SESSION's context usage, window size, and USD cost."
  (let ((update (json-object "sessionUpdate" "usage_update"
                             "used" (session-context-used-tokens session)
                             "size" (model-context-window (session-model session)))))
    (when (plusp (session-cost-usd session))
      (setf (gethash "cost" update)
            (json-object "amount" (coerce (session-cost-usd session) 'double-float)
                         "currency" "USD")))
    (acp-send-update server (session-id session) update)))

(defun acp-send-auth-status-update (server &optional (model *default-model*))
  "Emit an ACP auth/status_update notification reporting the credential status for MODEL."
  (let* ((provider (or (ignore-errors (model-provider model))
                       (return-from acp-send-auth-status-update)))
         (variable (provider-key-variable provider))
         (authenticated-p (or (uiop:getenvp variable) (api-key-entry variable)))
         (host (or (ignore-errors (uri:uri-host (uri:uri (provider-base-url provider))))
                   *gateway-base-url*)))
    (acp-write-frame
     server
     (json-object
      "jsonrpc" "2.0"
      "method" "auth/status_update"
      "params" (json-object
                "state" (if authenticated-p "authenticated" "unauthenticated")
                "accounts" (vector
                            (json-object
                             "label" (if authenticated-p
                                         provider
                                         (format nil "~a (~a unset)" provider variable))
                             "description" host
                             "active" (if authenticated-p t nil))))))))

(defun acp-apply-system-prompt-param (session params)
  "Apply an optional ACP systemPrompt object from session request PARAMS onto SESSION."
  (let ((sys (and (hash-table-p params) (gethash "systemPrompt" params))))
    (cond
      ((stringp sys)
       (setf (session-system-prompt session) sys
             (session-system-prompt-mode session) "append"))
      ((hash-table-p sys)
       (let ((mode (or (gethash "mode" sys) "append"))
             (content (gethash "content" sys))
             (parts nil))
         (cond
           ((stringp content)
            (push content parts))
           ((vectorp content)
            (loop for block across content
                  when (and (hash-table-p block)
                            (equal (gethash "type" block) "text")
                            (stringp (gethash "text" block)))
                    do (push (gethash "text" block) parts))))
         (setf (session-system-prompt session)
               (format nil "~{~a~^~%~}" (nreverse parts))
               (session-system-prompt-mode session)
               (if (stringp mode) (string-downcase mode) "append")))))))

(defun acp-post-session-bootstrap (server session)
  "Publish auth status, session title, slash commands, and usage after session creation or restore."
  (acp-send-auth-status-update server (session-model session))
  (when (plusp (length (session-title session)))
    (acp-send-update server (session-id session)
                     (json-object "sessionUpdate" "session_info_update"
                                  "title" (session-title session))))
  (acp-send-available-commands-update server session)
  (acp-send-usage-update server session))

(defun acp-make-session-llm (server session)
  "Instantiate the LLM backend for SESSION using SERVER's factory or the configured provider."
  (if (acp-llm-factory server)
      (funcall (acp-llm-factory server) session)
      (session-backend session)))

(defun acp-drain-steering (server session-id &key finish-if-empty)
  "Pop and return any pending steered user messages for SESSION-ID in FIFO order.
When FINISH-IF-EMPTY is true and no messages are queued, clear SESSION-ID from
ACP-ACTIVE-TURNS atomically under ACP-STATE-LOCK so later steering gets promptRequired."
  (bt:with-lock-held ((acp-state-lock server))
    (let ((queued (gethash session-id (acp-steering-queues server))))
      (cond
        (queued
         (remhash session-id (acp-steering-queues server))
         (nreverse queued))
        (finish-if-empty
         (remhash session-id (acp-active-turns server))
         nil)
        (t nil)))))

(defun acp-session-payload (session)
  "Build the ACP session/new, session/load, and session/resume response object for SESSION."
  (json-object
   "sessionId" (session-id session)
   "configOptions" (acp-config-options session)
   "modes" (json-object "currentModeId" *permission-mode*
                        "availableModes" (acp-available-modes))
   "models" (json-object "currentModelId" (session-model session)
                         "availableModels" (acp-available-models))))

(defun acp-single-line-preview (text &optional (max-len 72))
  "Collapse whitespace in TEXT and truncate to MAX-LEN characters for tool titles."
  (single-line-preview text max-len))

(defun acp-thought-summary-title (text)
  "Extract a clean single-line summary title from reasoning TEXT for kind=\"think\" tool calls."
  (loop for raw-line in (uiop:split-string (or text "") :separator '(#\Newline))
        for stripped = (re:regex-replace-all "^#+\\s*" (string-trim '(#\Space #\Tab #\Return) raw-line) "")
        for plain = (re:regex-replace-all "(\\*\\*|__|`|\\*)" stripped "")
        for clean = (acp-single-line-preview plain 72)
        when (plusp (length clean))
          return clean
        finally (return "")))

(defun acp-tool-call-title (name raw-args)
  "Build a descriptive ACP tool call title for tool NAME and argument table RAW-ARGS."
  (let ((args (when (hash-table-p raw-args) raw-args)))
    (cond
      ((null args) name)
      ((string= name "read")
       (let ((path (gethash "path" args))
             (offset (gethash "offset" args))
             (limit (gethash "limit" args)))
         (if (and (stringp path) (plusp (length path)))
             (cond
               ((and (integerp offset) (integerp limit))
                (format nil "~a (~d - ~d)" path offset (+ offset limit -1)))
               ((integerp offset)
                (format nil "~a (from ~d)" path offset))
               ((integerp limit)
                (format nil "~a (1 - ~d)" path limit))
               (t path))
             name)))
      ((member name '("write" "edit" "ls") :test #'string=)
       (let ((path (gethash "path" args)))
         (if (and (stringp path) (plusp (length path)))
             path
             (if (string= name "ls") "." name))))
      ((string= name "find")
       (let ((pattern (gethash "pattern" args))
             (path (gethash "path" args)))
         (cond
           ((and (stringp pattern) (stringp path) (plusp (length path)))
            (format nil "~a in ~a" pattern path))
           ((stringp pattern) pattern)
           (t name))))
      ((string= name "grep")
       (let ((pattern (gethash "pattern" args))
             (path (gethash "path" args)))
         (cond
           ((and (stringp pattern) (stringp path) (plusp (length path)))
            (format nil "\"~a\" in ~a" (acp-single-line-preview pattern 48) path))
           ((stringp pattern)
            (format nil "\"~a\"" (acp-single-line-preview pattern 60)))
           (t name))))
      ((string= name "lisp")
       (let ((preview (acp-single-line-preview (gethash "code" args) 64)))
         (if (plusp (length preview))
             (format nil "lisp ~a" preview)
             "lisp")))
      ((string= name "mcp_search")
       (let ((server (gethash "server" args))
             (query (gethash "query" args)))
         (cond
           ((and (stringp server) (stringp query) (plusp (length query)))
            (format nil "mcp_search ~a: ~a" server (acp-single-line-preview query 48)))
           ((and (stringp query) (plusp (length query)))
            (format nil "mcp_search ~a" (acp-single-line-preview query 56)))
           ((and (stringp server) (plusp (length server)))
            (format nil "mcp_search ~a" server))
           (t "mcp_search"))))
      ((string= name "mcp_call")
       (let ((server (gethash "server" args))
             (tool (gethash "tool" args)))
         (if (and (stringp server) (stringp tool))
             (format nil "~a/~a" server tool)
             name)))
      (t name))))

(defun acp-tool-call-locations (name raw-args cwd)
  "Build an ACP locations vector for file-targeting tool NAME and RAW-ARGS relative to CWD."
  (when (and (hash-table-p raw-args)
             (member name '("read" "write" "edit" "ls" "find" "grep") :test #'string=))
    (let ((raw-path (gethash "path" raw-args)))
      (when (and (stringp raw-path) (plusp (length raw-path)))
        (let* ((*session-cwd* cwd)
               (resolved (resolve-tool-path raw-path))
               (loc (json-object "path" resolved))
               (offset (gethash "offset" raw-args)))
          (when (and (string= name "read") (integerp offset) (plusp offset))
            (setf (gethash "line" loc) offset))
          (vector loc))))))

(defun acp-tool-result-content (res)
  "Build the ACP tool_call_update content vector from tool execution result plist RES."
  (let ((diff-items (and (getf res :ok) (getf res :diff-items)))
        (code (getf res :code))
        (text (or (getf res :text) "")))
    (if diff-items
        (coerce
         (loop for item in diff-items
               for obj = (json-object "type" "diff"
                                      "path" (getf item :path)
                                      "newText" (or (getf item :new-text) ""))
               do (when (stringp (getf item :old-text))
                    (setf (gethash "oldText" obj) (getf item :old-text)))
               collect obj)
         'vector)
        (let ((rendered (if (and (stringp code) (plusp (length code)))
                            (format nil "```lisp~%~a~%```~@[~%~%~a~]"
                                    (string-right-trim '(#\Newline #\Return) code)
                                    (when (plusp (length text)) text))
                            text)))
          (vector (json-object
                   "type" "content"
                   "content" (json-object
                              "type" "text"
                              "text" rendered)))))))

(defun acp-replay-session-history (server session)
  "Replay SESSION's stored conversation turns as session/update notifications for session/load."
  (let ((sid (session-id session))
        (cwd (session-cwd session))
        (tools (default-tools))
        (thought-idx 0))
    (dolist (msg (session-messages session))
      (case (getf msg :role)
        (:user
         (let ((text (or (getf msg :content) "")))
           (acp-send-update
            server sid
            (json-object "sessionUpdate" "user_message_chunk"
                         "content" (json-object "type" "text" "text" text)))))
        (:summary
         (acp-send-update
          server sid
          (json-object "sessionUpdate" "agent_message_chunk"
                       "content" (json-object "type" "text" "text" (or (getf msg :content) "")))))
        (:assistant
         (let ((reasoning (getf msg :reasoning))
               (content (getf msg :content))
               (calls (getf msg :tool-calls)))
           (when (and (stringp reasoning) (plusp (length reasoning)))
             (incf thought-idx)
             (let ((summary (acp-thought-summary-title reasoning)))
               (acp-send-update
                server sid
                (json-object "sessionUpdate" "tool_call"
                             "toolCallId" (format nil "replay-thought-~d" thought-idx)
                             "title" (if (plusp (length summary)) summary "Thinking")
                             "kind" "think"
                             "status" "completed"
                             "content" (vector (json-object
                                                "type" "content"
                                                "content" (json-object
                                                           "type" "text"
                                                           "text" reasoning)))))))
           (when (and (stringp content) (plusp (length content)))
             (acp-send-update
              server sid
              (json-object "sessionUpdate" "agent_message_chunk"
                           "content" (json-object "type" "text" "text" content))))
           (dolist (call calls)
             (let* ((cname (tool-call-name call))
                    (spec (find-tool-spec cname tools))
                    (raw-input (or (tool-call-arguments call)
                                   (parse-tool-arguments-safe
                                    (tool-call-arguments-json call))))
                    (locations (acp-tool-call-locations cname raw-input cwd))
                    (update (json-object "sessionUpdate" "tool_call"
                                         "toolCallId" (tool-call-id call)
                                         "title" (acp-tool-call-title cname raw-input)
                                         "kind" (if spec (tool-spec-kind spec) "other")
                                         "status" "in_progress"
                                         "rawInput" raw-input)))
               (when locations
                 (setf (gethash "locations" update) locations))
               (acp-send-update server sid update)))))
        (:tool-result
         (let ((ok (if (member :ok msg) (not (null (getf msg :ok))) t)))
           (acp-send-update
            server sid
            (json-object "sessionUpdate" "tool_call_update"
                         "toolCallId" (or (getf msg :tool-call-id) "")
                         "status" (if ok "completed" "failed")
                         "content" (vector (json-object
                                            "type" "content"
                                            "content" (json-object
                                                       "type" "text"
                                                       "text" (or (getf msg :content) ""))))))))))))

(defun acp-list-sessions-payload (server params)
  "Build the ACP session/list result combining saved disk sessions and active in-memory sessions."
  (let* ((cwd-param (gethash "cwd" params))
         (filter-cwd (when (and (stringp cwd-param) (plusp (length cwd-param)))
                       (normalize-cwd-path cwd-param)))
         (cursor-param (gethash "cursor" params))
         (start (or (and (stringp cursor-param)
                         (ignore-errors (parse-integer cursor-param)))
                    0))
         (page-size 50)
         (by-id (make-hash-table :test #'equal)))
    (dolist (sess (list-saved-sessions :cwd filter-cwd))
      (when (session-messages sess)
        (setf (gethash (session-id sess) by-id) sess)))
    (bt:with-lock-held ((acp-state-lock server))
      (maphash (lambda (sid sess)
                 (when (and (session-messages sess)
                            (or (null filter-cwd)
                                (string= filter-cwd (normalize-cwd-path (session-cwd sess)))))
                   (setf (gethash sid by-id) sess)))
               (acp-sessions server)))
    (let ((all nil))
      (maphash (lambda (sid sess)
                 (declare (ignore sid))
                 (push sess all))
               by-id)
      (setf all (sort all #'string> :key #'session-updated-at))
      (let* ((total (length all))
             (offset (min (max 0 start) total))
             (end (min (+ offset page-size) total))
             (page (subseq all offset end))
             (entries
               (coerce
                (loop for sess in page
                      for title = (if (plusp (length (session-title sess)))
                                      (session-title sess)
                                      (let ((derived (derive-session-title (session-messages sess))))
                                        (if (plusp (length derived)) derived (session-id sess))))
                      collect (json-object "sessionId" (session-id sess)
                                           "cwd" (normalize-cwd-path (session-cwd sess))
                                           "title" title
                                           "updatedAt" (session-updated-at sess)
                                           "createdAt" (session-created-at sess)))
                'vector))
             (result (json-object "sessions" entries)))
        (when (< end total)
          (setf (gethash "nextCursor" result) (format nil "~d" end)))
        result))))

(defun acp-resolve-session-for-restore (server sid cwd)
  "Find validated SID in SERVER's memory or load it from disk, registering it in SERVER."
  (when (valid-session-id-p sid)
    (let ((session (or (bt:with-lock-held ((acp-state-lock server))
                         (gethash sid (acp-sessions server)))
                       (handler-case (session-load-by-id sid) (error () nil)))))
      (when session
        (when (and (stringp cwd) (plusp (length cwd)))
          (setf (session-cwd session) (normalize-cwd-path cwd)))
        (bt:with-lock-held ((acp-state-lock server))
          (remhash (session-id session) (acp-deleted-sessions server))
          (setf (gethash (session-id session) (acp-sessions server)) session))
        session))))

(defun acp-extract-prompt (blocks)
  "Extract (VALUES TEXT IMAGES) from an ACP prompt content-block vector."
  (let ((text-parts nil)
        (images nil))
    (when (vectorp blocks)
      (loop for block across blocks
            for kind = (and (hash-table-p block) (gethash "type" block))
            do (cond
                 ((equal kind "text")
                  (push (or (gethash "text" block) "") text-parts))
                 ((equal kind "image")
                  (push (list :mime-type (or (gethash "mimeType" block) "image/png")
                              :data (or (gethash "data" block) ""))
                        images))
                 ((equal kind "resource")
                  (let ((res-text (json-get block "resource" "text")))
                    (when (stringp res-text)
                      (push res-text text-parts)))))))
    (values (format nil "~{~a~^~%~}" (nreverse text-parts))
            (nreverse images))))

(defun acp-set-mode (server mode)
  "Set the controller's shared permission MODE and announce it to every session of every client
the controller serves, SERVER's included."
  (set-permission-mode mode)
  (dolist (each (adjoin server (bt:with-lock-held (*acp-servers-lock*) (copy-list *acp-servers*))))
    (dolist (session (bt:with-lock-held ((acp-state-lock each))
                       (loop for session being the hash-values of (acp-sessions each)
                             collect session)))
      (ignore-errors
        (acp-send-update each (session-id session)
                         (json-object "sessionUpdate" "current_mode_update" "currentModeId" mode))
        (acp-send-config-options-update each session))))
  mode)

(defun acp-apply-session-model (session model &key (persist t))
  "Update SESSION's active MODEL and optionally persist when history exists."
  (setf (session-model session) model)
  (when (and persist (session-messages session))
    (ignore-errors (session-save session)))
  model)

(defun acp-handle-slash-command (server session prompt-text)
  "Handle built-in /mode, /model, /effort, /compact, /autocompact, /usage, /mcp, /status, /reset, and /help commands.
Returns T when handled (after streaming the response), or NIL for ordinary prompts."
  (let ((trimmed (string-trim '(#\Space #\Tab #\Newline) prompt-text)))
    (cond
      ((or (string= trimmed "/mode") (uiop:string-prefix-p "/mode " trimmed))
       (let ((mode (string-trim '(#\Space #\Tab) (subseq trimmed 5))))
         (acp-send-update server (session-id session)
                          (json-object "sessionUpdate" "agent_message_chunk"
                                       "content" (json-object
                                                  "type" "text"
                                                  "text" (cond
                                                           ((zerop (length mode))
                                                            (format nil "Mode: ~a." *permission-mode*))
                                                           ((member mode *permission-modes* :test #'string=)
                                                            (acp-set-mode server mode)
                                                            (format nil "Switched every session of this project to ~a." mode))
                                                           (t
                                                            (format nil "Unsupported mode ~a. Choose one of: ~{~a~^, ~}."
                                                                    mode *permission-modes*))))))
         t))
      ((uiop:string-prefix-p "/model " trimmed)
       (let ((model (string-trim '(#\Space #\Tab) (subseq trimmed 7))))
         (acp-apply-session-model session model :persist nil)
         (acp-send-auth-status-update server (session-model session))
         (acp-send-config-options-update server session)
         (acp-send-usage-update server session)
         (acp-send-update server (session-id session)
                          (json-object "sessionUpdate" "agent_message_chunk"
                                       "content" (json-object
                                                  "type" "text"
                                                  "text" (format nil "Switched model to ~a." model))))
         t))
      ((uiop:string-prefix-p "/effort " trimmed)
       (let ((effort (string-downcase (string-trim '(#\Space #\Tab) (subseq trimmed 8)))))
         (if (valid-reasoning-effort-p effort)
             (progn
               (setf (session-reasoning-effort session) effort)
               (acp-send-config-options-update server session)
               (acp-send-update server (session-id session)
                                (json-object "sessionUpdate" "agent_message_chunk"
                                             "content" (json-object
                                                        "type" "text"
                                                        "text" (format nil "Switched reasoning effort to ~a." effort)))))
             (acp-send-update server (session-id session)
                              (json-object "sessionUpdate" "agent_message_chunk"
                                           "content" (json-object
                                                      "type" "text"
                                                      "text" (format nil "Unsupported effort ~a. Choose one of: ~{~a~^, ~}."
                                                                     effort (mapcar #'first *reasoning-effort-levels*))))))
         t))
      ((or (string= trimmed "/compact")
           (uiop:string-prefix-p "/compact " trimmed))
       (let ((instructions (if (> (length trimmed) 8)
                               (string-trim '(#\Space #\Tab) (subseq trimmed 8))
                               nil)))
         (handler-case
             (multiple-value-bind (compacted info)
                 (compact-session session
                                  :llm (acp-make-session-llm server session)
                                  :instructions instructions)
               (acp-send-usage-update server session)
               (acp-send-update server (session-id session)
                                (json-object "sessionUpdate" "agent_message_chunk"
                                             "content" (json-object
                                                        "type" "text"
                                                        "text" (if compacted
                                                                   (format nil "Compacted session history.~%~%~a" info)
                                                                   info)))))
           (error (condition)
             (acp-send-update server (session-id session)
                              (json-object "sessionUpdate" "agent_message_chunk"
                                           "content" (json-object
                                                      "type" "text"
                                                      "text" (format nil "Compaction failed: ~a" condition))))))
         t))
      ((or (string= trimmed "/autocompact")
           (uiop:string-prefix-p "/autocompact " trimmed))
       (let* ((arg (if (> (length trimmed) 12) (subseq trimmed 12) ""))
              (enabled (apply-autocompact-setting session arg)))
         (when (session-messages session)
           (ignore-errors (session-save session)))
         (acp-send-update server (session-id session)
                          (json-object "sessionUpdate" "agent_message_chunk"
                                       "content" (json-object
                                                  "type" "text"
                                                  "text" (format nil "Automatic compaction is ~a."
                                                                 (if enabled "on" "off")))))
         t))
      ((or (string= trimmed "/usage")
           (uiop:string-prefix-p "/usage " trimmed))
       (let ((arg (string-downcase
                   (string-trim '(#\Space #\Tab)
                                (if (> (length trimmed) 6) (subseq trimmed 6) "")))))
         (acp-send-update server (session-id session)
                          (json-object "sessionUpdate" "agent_message_chunk"
                                       "content" (json-object
                                                  "type" "text"
                                                  "text" (if (string= arg "all")
                                                             (format-aggregate-usage session)
                                                             (format-session-usage session)))))
         t))
      ((string= trimmed "/status")
       (let* ((kb-summary
                (if *controller-kb*
                    (let* ((ctx (kb:make-client-context :actor "status"
                                                        :project "default"
                                                        :domain (kb:service-domain-of *controller-kb*)))
                           (rep (kb:client-request *controller-kb*
                                                   (list :v 1 :op :status :request "slash-status")
                                                   ctx)))
                      (if (getf rep :error)
                          "offline"
                          (format nil "online(seq=~d,claims=~d)"
                                  (or (getf (getf rep :data) :seq) 0)
                                  (or (getf (getf rep :data) :claims-count) 0))))
                    "off"))
              (jobs-summary
                (if *controller-job-manager*
                    (let* ((all (list-jobs *controller-job-manager*))
                           (active (count :running all :key (lambda (j) (getf j :status)))))
                      (format nil "~d/~d" active (length all)))
                    "0/0")))
         (acp-send-update server (session-id session)
                          (json-object "sessionUpdate" "agent_message_chunk"
                                       "content" (json-object
                                                  "type" "text"
                                                  "text" (format nil "cl-ag session=~a model=~a effort=~a mode=~a autocompact=~a cwd=~a messages=~d context=~d/~d tokens=~d/~d kb=~a jobs=~a"
                                                                 (session-id session)
                                                                 (session-model session)
                                                                 (session-reasoning-effort session)
                                                                 *permission-mode*
                                                                 (if (session-autocompact-p session) "on" "off")
                                                                 (session-cwd session)
                                                                 (length (session-messages session))
                                                                 (session-context-used-tokens session)
                                                                 (model-context-window (session-model session))
                                                                 (session-input-tokens session)
                                                                 (session-output-tokens session)
                                                                 kb-summary
                                                                 jobs-summary)))))
       t)
      ((string= trimmed "/reset")
       (setf (session-messages session) nil
             (session-last-input-tokens session) 0)
       (push-image-context session nil)
       (acp-send-usage-update server session)
       (acp-send-update server (session-id session)
                        (json-object "sessionUpdate" "agent_message_chunk"
                                     "content" (json-object "type" "text"
                                                            "text" "Cleared this session's conversation and its context in the image.")))
       t)
      ((or (string= trimmed "/mcp") (uiop:string-prefix-p "/mcp " trimmed))
       (let* ((manager (or *mcp-manager* (setf *mcp-manager* (load-mcp-config))))
              (words (remove "" (uiop:split-string (subseq trimmed 4) :separator '(#\Space #\Tab))
                             :test #'string=))
              (servers (sort (loop for each being the hash-values of (mcp-servers manager)
                                   collect each)
                             #'string< :key #'mcp-server-name))
              (name (second words))
              (target (and (= 2 (length words)) (string= (first words) "login")
                           (gethash name (mcp-servers manager)))))
         (labels ((say (text)
                    "Send TEXT to the session as an agent message."
                    (acp-send-update server (session-id session)
                                     (json-object "sessionUpdate" "agent_message_chunk"
                                                  "content" (json-object "type" "text" "text" text))))
                  (login-one (entry)
                    "Log in to MCP server ENTRY with OAuth and report progress."
                    (let ((entry-name (mcp-server-name entry)))
                      (handler-case
                          (progn
                            (mcp-oauth-login entry
                                             :on-url (lambda (url)
                                                       (say (format nil "Log in to ~a in the browser. If it does not open, visit:~%~a~%"
                                                                    entry-name url))
                                                       (open-in-browser url)))
                            (say (format nil "Logged in to ~a.~%" entry-name)))
                        (error (condition)
                          (say (format nil "Login to ~a failed: ~a~%" entry-name condition)))))))
           (cond
             ((null words)
              (say (format nil "~:[No MCP servers are configured.~;MCP servers:~%~:*~{- ~a (~a): ~a~%~}Log in with /mcp login NAME or /mcp login all.~]"
                           (loop for each in servers
                                 append (list (mcp-server-name each) (mcp-server-url each)
                                              (mcp-oauth-state each))))))
             (target
              (login-one target))
             ((equal words '("login" "all"))
              (let ((pending (remove-if (lambda (each) (string= "logged in" (mcp-oauth-state each)))
                                        servers)))
                (cond
                  ((null servers)
                   (say "No MCP servers are configured."))
                  ((null pending)
                   (say "All MCP servers are already logged in."))
                  (t
                   (dolist (each pending)
                     (if (and (string= "access token expired, refresh token stored"
                                       (mcp-oauth-state each))
                              (ignore-errors (mcp-oauth-access-token each)))
                         (say (format nil "Refreshed login for ~a.~%" (mcp-server-name each)))
                         (login-one each)))))))
             ((and (= 2 (length words)) (string= (first words) "login"))
              (say (format nil "Unknown MCP server: ~a." name)))
             (t
              (say "Usage: /mcp, /mcp login NAME, or /mcp login all."))))
         t))
      ((or (string= trimmed "/login") (uiop:string-prefix-p "/login " trimmed)
           (string= trimmed "/logout") (uiop:string-prefix-p "/logout " trimmed))
       (let ((words (remove "" (uiop:split-string trimmed :separator '(#\Space #\Tab)) :test #'string=)))
         (flet ((say (text)
                  "Send TEXT to the session as an agent message."
                  (acp-send-update server (session-id session)
                                   (json-object "sessionUpdate" "agent_message_chunk"
                                                "content" (json-object "type" "text" "text" text)))))
           (cond
             ((equal words '("/login" "openai"))
              (handler-case
                  (progn
                    (chatgpt-login :on-url (lambda (url)
                                             (say (format nil "Sign in with ChatGPT in the browser. If it does not open, visit:~%~a~%"
                                                          url))
                                             (open-in-browser url)))
                    (say "Signed in with ChatGPT; OpenAI models use your ChatGPT plan."))
                (error (condition)
                  (say (format nil "Sign in with ChatGPT failed: ~a" condition)))))
             ((equal words '("/logout" "openai"))
              (store-chatgpt-credential nil)
              (say "Removed the ChatGPT sign-in; OpenAI models use OPENAI_API_KEY."))
             (t
              (say "Usage: /login openai, or /logout openai."))))
         t))
      ((string= trimmed "/help")
       (acp-send-update server (session-id session)
                        (json-object "sessionUpdate" "agent_message_chunk"
                                     "content" (json-object "type" "text"
                                                            "text" "Commands: /mode [auto|bypassPermissions], /model <id>, /effort <level>, /compact [instructions], /autocompact [on|off|toggle], /skill:<name>, /usage [all], /mcp [login NAME|all], /login openai, /logout openai, /status, /reset, /help")))
       t)
      (t nil))))

(defun acp-run-prompt-turn (server req-id session prompt-blocks &optional pre-cancel-flag)
  "Execute one ACP session/prompt turn for SESSION and reply with stopReason and usage."
  (let* ((sid (session-id session))
         (cancel-flag (or pre-cancel-flag (list nil)))
         (replied-p nil))
    (unless pre-cancel-flag
      (bt:with-lock-held ((acp-state-lock server))
        (setf (gethash sid (acp-cancel-flags server)) cancel-flag
              (gethash sid (acp-active-turns server)) t)))
    (unwind-protect
         (handler-case
             (multiple-value-bind (prompt-text images) (acp-extract-prompt prompt-blocks)
               (if (acp-handle-slash-command server session prompt-text)
                   (progn
                     (acp-send-result server req-id (json-object "stopReason" "end_turn"))
                     (setf replied-p t))
                   (let* ((*cancel-flag* cancel-flag)
                          (llm (acp-make-session-llm server session))
                          (*llm-backend* llm)
                          (expanded-prompt (expand-skill-prompt prompt-text (session-cwd session)))
                          (thought-counter 0)
                          (active-thought-id nil)
                          (active-thought-buf nil)
                          (last-thought-title "")
                          (last-thought-emit 0)
                          (thought-interval (round (* 0.25 internal-time-units-per-second)))
                          (stop-reason "end_turn"))
                     (flet ((finish-active-thought (&optional (status "completed"))
                              "Complete any in-progress kind=\"think\" tool call with its final summary and body."
                              (when active-thought-id
                                (let* ((full-text (if active-thought-buf
                                                      (copy-seq active-thought-buf)
                                                      ""))
                                       (summary (acp-thought-summary-title full-text)))
                                  (acp-send-update
                                   server sid
                                   (json-object
                                    "sessionUpdate" "tool_call_update"
                                    "toolCallId" active-thought-id
                                    "status" status
                                    "title" (if (plusp (length summary)) summary "Thinking")
                                    "content" (vector (json-object
                                                       "type" "content"
                                                       "content" (json-object
                                                                  "type" "text"
                                                                  "text" full-text))))))
                                (setf active-thought-id nil
                                      active-thought-buf nil
                                      last-thought-title ""
                                      last-thought-emit 0))))
                       (record-user-request prompt-text)
                       (when (zerop (length (session-title session)))
                         (let ((title (sanitize-session-title prompt-text)))
                           (when (plusp (length title))
                             (setf (session-title session) title)
                             (acp-send-update server sid
                                              (json-object "sessionUpdate" "session_info_update"
                                                           "title" title)))))
                       (handler-case
                           (unwind-protect
                                (invoke expanded-prompt
                                        :session session
                                        :images images
                                        :llm llm
                                        :on-text-delta
                                        (lambda (delta)
                                          (finish-active-thought)
                                          (acp-send-update
                                           server sid
                                           (json-object "sessionUpdate" "agent_message_chunk"
                                                        "content" (json-object "type" "text" "text" delta))))
                                        :on-thought-delta
                                        (lambda (delta)
                                          (when (and (stringp delta) (plusp (length delta)))
                                            (if active-thought-id
                                                (progn
                                                  (loop for ch across delta
                                                        do (vector-push-extend ch active-thought-buf))
                                                  (let* ((now (get-internal-real-time))
                                                         (summary (acp-thought-summary-title active-thought-buf))
                                                         (title-changed (and (plusp (length summary))
                                                                             (not (string= summary last-thought-title)))))
                                                    (when (or title-changed
                                                              (>= (- now last-thought-emit) thought-interval))
                                                      (setf last-thought-emit now)
                                                      (when title-changed
                                                        (setf last-thought-title summary))
                                                      (let ((update (json-object
                                                                     "sessionUpdate" "tool_call_update"
                                                                     "toolCallId" active-thought-id
                                                                     "status" "in_progress"
                                                                     "content" (vector (json-object
                                                                                        "type" "content"
                                                                                        "content" (json-object
                                                                                                   "type" "text"
                                                                                                   "text" (copy-seq active-thought-buf)))))))
                                                        (when (plusp (length summary))
                                                          (setf (gethash "title" update) summary))
                                                        (acp-send-update server sid update)))))
                                                (progn
                                                  (incf thought-counter)
                                                  (setf active-thought-id (format nil "thought-~a-~d" req-id thought-counter)
                                                        active-thought-buf (make-array (max 256 (length delta))
                                                                                       :element-type 'character
                                                                                       :adjustable t
                                                                                       :fill-pointer 0)
                                                        last-thought-emit (get-internal-real-time))
                                                  (loop for ch across delta
                                                        do (vector-push-extend ch active-thought-buf))
                                                  (let ((summary (acp-thought-summary-title active-thought-buf)))
                                                    (setf last-thought-title summary)
                                                    (acp-send-update
                                                     server sid
                                                     (json-object
                                                      "sessionUpdate" "tool_call"
                                                      "toolCallId" active-thought-id
                                                      "title" (if (plusp (length summary)) summary "...")
                                                      "kind" "think"
                                                      "status" "in_progress"
                                                      "content" (vector (json-object
                                                                         "type" "content"
                                                                         "content" (json-object
                                                                                    "type" "text"
                                                                                    "text" (copy-seq active-thought-buf)))))))))))
                                        :on-tool-start
                                        (lambda (cid name kind raw-args)
                                          (finish-active-thought)
                                          (let ((locations (acp-tool-call-locations name raw-args (session-cwd session)))
                                                (update (json-object "sessionUpdate" "tool_call"
                                                                     "toolCallId" cid
                                                                     "title" (acp-tool-call-title name raw-args)
                                                                     "kind" kind
                                                                     "status" "in_progress"
                                                                     "rawInput" raw-args)))
                                            (when locations
                                              (setf (gethash "locations" update) locations))
                                            (acp-send-update server sid update)))
                                        :on-tool-end
                                        (lambda (cid name res)
                                          (declare (ignore name))
                                          (acp-send-update
                                           server sid
                                           (json-object
                                            "sessionUpdate" "tool_call_update"
                                            "toolCallId" cid
                                            "status" (if (getf res :ok) "completed" "failed")
                                            "content" (acp-tool-result-content res))))
                                        :on-usage-update
                                        (lambda (sess)
                                          (acp-send-usage-update server sess))
                                        :drain-steering-fn
                                        (lambda (&optional finish-if-empty)
                                          (acp-drain-steering server sid :finish-if-empty finish-if-empty)))
                             (finish-active-thought))
                         (agent-aborted ()
                           (setf stop-reason "cancelled"))
                         (error (condition)
                           (acp-send-update server sid
                                            (json-object "sessionUpdate" "agent_message_chunk"
                                                         "content" (json-object
                                                                    "type" "text"
                                                                    "text" (format nil "~%Error: ~a" condition))))
                           (setf stop-reason "end_turn"))))
                     (unless (bt:with-lock-held ((acp-state-lock server))
                               (gethash sid (acp-deleted-sessions server)))
                       (ignore-errors (session-save session)))
                     (acp-send-result
                      server req-id
                      (json-object
                       "stopReason" stop-reason
                       "usage" (json-object
                                "inputTokens" (session-input-tokens session)
                                "outputTokens" (session-output-tokens session)
                                "thoughtTokens" (session-thought-tokens session)
                                "cachedReadTokens" (session-cached-tokens session)
                                "totalTokens" (+ (session-input-tokens session)
                                                 (session-output-tokens session)))))
                     (setf replied-p t))))
           (error (condition)
             (unless replied-p
               (ignore-errors
                 (acp-send-error server req-id -32603 (princ-to-string condition)))
               (setf replied-p t))))
      (bt:with-lock-held ((acp-state-lock server))
        (when (eq (gethash sid (acp-cancel-flags server)) cancel-flag)
          (remhash sid (acp-cancel-flags server))
          (remhash sid (acp-active-turns server))
          (remhash sid (acp-steering-queues server)))))))

(defun acp-cancel-session (server session-id)
  "Signal cancellation of SESSION-ID's active turn."
  (bt:with-lock-held ((acp-state-lock server))
    (let ((flag (gethash session-id (acp-cancel-flags server))))
      (when (consp flag)
        (setf (car flag) t)))))

(defun acp-handle-message (server msg)
  "Dispatch one decoded ACP JSON-RPC 2.0 message hash table MSG."
  (let ((method (gethash "method" msg))
        (id (gethash "id" msg))
        (params (or (gethash "params" msg) (json-object))))
    (cond
      ((null method)
       nil)
      ((equal method "initialize")
       (acp-send-result
        server id
        (json-object
         "protocolVersion" 1
         "agentInfo" (json-object "name" "cl-ag" "title" "CL-Ag" "version" "0.2.0")
         "agentCapabilities" (json-object
                              "loadSession" t
                              "promptCapabilities" (json-object "image" t "embeddedContext" t)
                              "sessionCapabilities" (json-object "list" (json-object)
                                                                 "resume" (json-object)
                                                                 "fork" (json-object)
                                                                 "delete" (json-object)
                                                                 "systemPrompt" (json-object)))
         "modes" (json-object "currentModeId" *permission-mode*
                              "availableModes" (acp-available-modes))
         "_meta" (json-object "steering" (json-object "supported" t)))))
      ((equal method "authenticate")
       (acp-send-result server id (json-object))
       (acp-send-auth-status-update server))
      ((equal method "session/new")
       (let ((raw-cwd (gethash "cwd" params)))
         (if (and raw-cwd (not (stringp raw-cwd)))
             (acp-send-error server id -32602 "cwd must be a string.")
             (let* ((cwd (or raw-cwd (fs:cwd)))
                    (session (make-session :cwd cwd)))
               (acp-apply-system-prompt-param session params)
               (bt:with-lock-held ((acp-state-lock server))
                 (remhash (session-id session) (acp-deleted-sessions server))
                 (setf (gethash (session-id session) (acp-sessions server)) session))
               (acp-send-result server id (acp-session-payload session))
               (acp-post-session-bootstrap server session)))))
      ((member method '("session/load" "session/resume") :test #'equal)
       (let* ((sid (gethash "sessionId" params))
              (session (acp-resolve-session-for-restore server sid (gethash "cwd" params))))
         (if session
             (progn
               (acp-apply-system-prompt-param session params)
               (when (equal method "session/load")
                 (acp-replay-session-history server session))
               (acp-send-result server id (acp-session-payload session))
               (acp-post-session-bootstrap server session))
             (acp-send-error server id -32602 (format nil "Unknown sessionId: ~a" sid)))))
      ((equal method "session/fork")
       (let* ((sid (gethash "sessionId" params))
              (source (acp-resolve-session-for-restore server sid nil)))
         (if source
             (let ((forked (session-fork source :cwd (gethash "cwd" params) :save nil)))
               (acp-apply-system-prompt-param forked params)
               (ignore-errors (session-save forked))
               (bt:with-lock-held ((acp-state-lock server))
                 (remhash (session-id forked) (acp-deleted-sessions server))
                 (setf (gethash (session-id forked) (acp-sessions server)) forked))
               (acp-send-result server id (acp-session-payload forked))
               (acp-post-session-bootstrap server forked))
             (acp-send-error server id -32602 (format nil "Unknown sessionId: ~a" sid)))))
      ((equal method "session/delete")
       (let* ((sid (gethash "sessionId" params))
              (removed-mem nil)
              (removed-disk nil))
         (if (not (valid-session-id-p sid))
             (acp-send-error server id -32602 (format nil "Invalid sessionId: ~a" sid))
             (progn
               (bt:with-lock-held ((acp-state-lock server))
                 (setf (gethash sid (acp-deleted-sessions server)) t
                       removed-mem (remhash sid (acp-sessions server))))
               (acp-cancel-session server sid)
               (setf removed-disk (session-delete sid))
               (if (or removed-mem removed-disk)
                   (acp-send-result server id (json-object))
                   (acp-send-error server id -32602 (format nil "Unknown sessionId: ~a" sid)))))))
      ((equal method "_session/steering")
       (let ((sid (gethash "sessionId" params))
             (prompt (gethash "prompt" params)))
         (multiple-value-bind (text images) (acp-extract-prompt prompt)
           (let* ((cwd (bt:with-lock-held ((acp-state-lock server))
                         (let ((sess (gethash sid (acp-sessions server))))
                           (if sess (session-cwd sess) (fs:cwd)))))
                  (expanded (expand-skill-prompt text cwd))
                  (injected
                    (bt:with-lock-held ((acp-state-lock server))
                      (when (gethash sid (acp-active-turns server))
                        (push (list :role :user :content expanded :images images)
                              (gethash sid (acp-steering-queues server)))
                        t))))
             (when injected
               (record-user-request text))
             (acp-send-result server id
                              (json-object "outcome"
                                           (if injected "injected" "promptRequired")))))))
      ((equal method "_image/kill")
       (let ((stop-p nil))
         (bt:with-lock-held (*controller-state-lock*)
           (unless *controller-stopping*
             (setf *controller-stopping* t
                   stop-p t)))
         (let ((reason (if *worker-client*
                           (worker-dump *worker-client* :restart nil)
                           "The image is not running.")))
           (when *worker-client*
             (worker-close *worker-client*))
           (acp-send-result server id (json-object "dumped" (null reason) "reason" (or reason "")))
           (when stop-p
             (release-controller-resources)
             (stop-controller)))))
      ((equal method "session/list")
       (acp-send-result server id (acp-list-sessions-payload server params)))
      ((equal method "session/set_mode")
       (let* ((sid (gethash "sessionId" params))
              (mode (gethash "modeId" params))
              (session (bt:with-lock-held ((acp-state-lock server))
                         (gethash sid (acp-sessions server)))))
         (cond
           ((null session)
            (acp-send-error server id -32602 "Unknown sessionId."))
           ((not (member mode *permission-modes* :test #'equal))
            (acp-send-error server id -32602 (format nil "Unsupported mode: ~a" mode)))
           (t
            (acp-set-mode server mode)
            (acp-send-result server id (json-object))))))
      ((equal method "session/set_model")
       (let* ((sid (gethash "sessionId" params))
              (model (or (gethash "modelId" params) *default-model*))
              (session (bt:with-lock-held ((acp-state-lock server))
                         (gethash sid (acp-sessions server)))))
         (if session
             (progn
               (acp-apply-session-model session model)
               (acp-send-auth-status-update server (session-model session))
               (acp-send-config-options-update server session)
               (acp-send-usage-update server session)
               (acp-send-result server id (json-object)))
             (acp-send-error server id -32602 "Unknown sessionId."))))
      ((equal method "session/set_config_option")
       (let* ((sid (gethash "sessionId" params))
              (cid (gethash "configId" params))
              (val (gethash "value" params))
              (session (bt:with-lock-held ((acp-state-lock server))
                         (gethash sid (acp-sessions server)))))
         (cond
           ((null session)
            (acp-send-error server id -32602 "Unknown sessionId."))
           ((not (stringp val))
            (acp-send-error server id -32602 (format nil "Expected string value for config option: ~a" cid)))
           ((equal cid "mode")
            (if (member val *permission-modes* :test #'equal)
                (progn
                  (acp-set-mode server val)
                  (acp-send-result server id (json-object "configOptions" (acp-config-options session))))
                (acp-send-error server id -32602 (format nil "Unsupported mode: ~a" val))))
           ((equal cid "model")
            (acp-apply-session-model session val)
            (acp-send-auth-status-update server (session-model session))
            (acp-send-result server id (json-object "configOptions" (acp-config-options session)))
            (acp-send-usage-update server session))
           ((member cid '("thought_level" "effort") :test #'equal)
            (if (valid-reasoning-effort-p val)
                (progn
                  (setf (session-reasoning-effort session) (string-downcase val))
                  (when (session-messages session)
                    (ignore-errors (session-save session)))
                  (acp-send-result server id (json-object "configOptions" (acp-config-options session))))
                (acp-send-error server id -32602 (format nil "Unsupported reasoning effort: ~a" val))))
           (t
            (acp-send-error server id -32602 (format nil "Unknown configId: ~a" cid))))))
      ((equal method "session/prompt")
       (let* ((sid (gethash "sessionId" params))
              (prompt (gethash "prompt" params))
              (session nil)
              (already-active nil)
              (cancel-flag nil))
         (bt:with-lock-held ((acp-state-lock server))
           (setf session (gethash sid (acp-sessions server)))
           (when session
             (if (gethash sid (acp-active-turns server))
                 (setf already-active t)
                 (setf cancel-flag (list nil)
                       (gethash sid (acp-cancel-flags server)) cancel-flag
                       (gethash sid (acp-active-turns server)) t))))
         (cond
           ((null session)
            (acp-send-error server id -32602 "Unknown sessionId."))
           (already-active
            (acp-send-error server id -32000 "A prompt turn is already active for this session."))
           ((acp-synchronous-p server)
            (acp-run-prompt-turn server id session prompt cancel-flag))
           (t
            (handler-case
                (bt:make-thread
                 (lambda () (acp-run-prompt-turn server id session prompt cancel-flag))
                 :name (format nil "cl-ag-turn-~a" sid))
              (error (condition)
                (bt:with-lock-held ((acp-state-lock server))
                  (when (eq (gethash sid (acp-cancel-flags server)) cancel-flag)
                    (remhash sid (acp-cancel-flags server))
                    (remhash sid (acp-active-turns server))))
                (acp-send-error server id -32603 (princ-to-string condition))))))))
      ((equal method "session/cancel")
       (let ((sid (gethash "sessionId" params)))
         (when sid (acp-cancel-session server sid))))
      ((equal method "_kb/status")
       (if *controller-kb*
           (let* ((proj (or (gethash "project" params) "default"))
                  (ctx (kb:make-client-context :actor "acp-client" :project proj
                                               :domain (kb:service-domain-of *controller-kb*)))
                  (reply (kb:handle-json-request *controller-kb*
                                                 (json-object "v" 1 "op" "status" "request" (princ-to-string id))
                                                 ctx)))
             (acp-send-result server id reply))
           (acp-send-result server id (json-object "available" nil "reason" "KB service not active."))))
      ((equal method "_kb/request")
       (if *controller-kb*
           (let* ((proj (or (gethash "project" params) "default"))
                  (req-payload (gethash "payload" params))
                  (ctx (kb:make-client-context :actor (or (gethash "actor" params) "acp-client")
                                               :project proj
                                               :domain (kb:service-domain-of *controller-kb*)
                                               :provider-disclosable (multiple-value-bind (v found)
                                                                         (gethash "providerDisclosable" params)
                                                                       (if found (not (null v)) t)))))
             (if (hash-table-p req-payload)
                 (acp-send-result server id (kb:handle-json-request *controller-kb* req-payload ctx))
                 (acp-send-error server id -32602 "_kb/request requires object params.payload.")))
           (acp-send-error server id -32000 "KB service not active.")))
      ((equal method "_kb/wiki-ingest")
       (if *controller-kb*
           (let* ((ctx (kb:make-client-context :actor (or (gethash "actor" params) "acp-client")
                                               :project (or (gethash "project" params) "org-wiki")
                                               :domain (kb:service-domain-of *controller-kb*)
                                               :visibility :domain
                                               :provider-disclosable t))
                  (res (kb-wiki-ingest *controller-kb* ctx
                                       :title (gethash "title" params)
                                       :body (gethash "body" params)
                                       :source (or (gethash "source" params) "acp")
                                       :supersedes (gethash "supersedes" params)
                                       :todo (not (null (gethash "todo" params))))))
             (acp-send-result server id (kb::sexp-value->json res)))
           (acp-send-error server id -32000 "KB service not active.")))
      ((equal method "_kb/wiki-query")
       (if *controller-kb*
           (let* ((ctx (kb:make-client-context :actor (or (gethash "actor" params) "acp-client")
                                               :project (or (gethash "project" params) "org-wiki")
                                               :domain (kb:service-domain-of *controller-kb*)
                                               :visibility :domain
                                               :for-provider nil))
                  (res (kb-wiki-query *controller-kb* ctx
                                      :query (or (gethash "query" params) "")
                                      :project (gethash "project" params)
                                      :predicate (gethash "predicate" params)
                                      :open-actions-only (not (null (gethash "openActionsOnly" params)))
                                      :limit (or (gethash "limit" params) 50))))
             (acp-send-result server id (kb::sexp-value->json res)))
           (acp-send-error server id -32000 "KB service not active.")))
      ((equal method "_kb/wiki-lint")
       (if *controller-kb*
           (let* ((ctx (kb:make-client-context :actor "acp-client"
                                               :project "org-wiki"
                                               :domain (kb:service-domain-of *controller-kb*)
                                               :visibility :domain
                                               :for-provider nil))
                  (res (kb-wiki-lint *controller-kb* ctx)))
             (acp-send-result server id (kb::sexp-value->json res)))
           (acp-send-error server id -32000 "KB service not active.")))
      ((equal method "_kb/wiki-capture")
       (if *controller-kb*
           (let* ((ctx (kb:make-client-context :actor (or (gethash "actor" params) "acp-client")
                                               :project "org-inbox"
                                               :domain (kb:service-domain-of *controller-kb*)
                                               :visibility :domain
                                               :provider-disclosable t))
                  (res (kb-wiki-capture *controller-kb* ctx
                                        :title (gethash "title" params)
                                        :note (gethash "note" params)
                                        :source (or (gethash "source" params) "emacs-capture")
                                        :todo (not (null (gethash "todo" params))))))
             (acp-send-result server id (kb::sexp-value->json res)))
           (acp-send-error server id -32000 "KB service not active.")))
      ((equal method "_jobs/start")
       (if *controller-job-manager*
           (let* ((objective (gethash "objective" params))
                  (cwd (or (gethash "cwd" params) (fs:cwd)))
                  (work-id (gethash "workId" params))
                  (role (or (gethash "role" params) "investigator"))
                  (mode (if (equal (gethash "mode" params) "writer") :writer :read-only))
                  (inputs (let ((v (gethash "inputs" params))) (when (vectorp v) (coerce v 'list))))
                  (checks (let ((v (gethash "checks" params))) (when (vectorp v) (coerce v 'list))))
                  (handle (start-agent-job *controller-job-manager*
                                           :objective objective :cwd cwd :work-id work-id
                                           :role role :mode mode :inputs inputs :checks checks)))
             (acp-send-result server id (job-summary->json handle)))
           (acp-send-error server id -32000 "Job manager not active.")))
      ((equal method "_jobs/status")
       (if *controller-job-manager*
           (let ((st (get-job-status *controller-job-manager* (gethash "jobId" params))))
             (if st
                 (acp-send-result server id (job-summary->json st))
                 (acp-send-error server id -32602 "Unknown jobId.")))
           (acp-send-error server id -32000 "Job manager not active.")))
      ((equal method "_jobs/list")
       (if *controller-job-manager*
           (acp-send-result server id
                            (json-object "jobs" (coerce (mapcar #'job-summary->json
                                                                (list-jobs *controller-job-manager*))
                                                        'vector)))
           (acp-send-result server id (json-object "jobs" (vector)))))
      ((equal method "_jobs/cancel")
       (if *controller-job-manager*
           (let ((ok (cancel-job *controller-job-manager* (gethash "jobId" params))))
             (acp-send-result server id (json-object "cancelled" (if ok t nil))))
           (acp-send-error server id -32000 "Job manager not active.")))
      (id
       (acp-send-error server id -32601 (format nil "Method not found: ~a" method))))))

(defun run-acp-server (&key (input *standard-input*) (output *standard-output*)
                            llm-factory synchronous-p)
  "Run the ACP JSON-RPC 2.0 server loop for one client, reading lines from INPUT and writing to
OUTPUT, until INPUT ends. A message may hold strings of any length, such as a large pasted image."
  (let ((server (make-instance 'acp-server
                               :input input
                               :output output
                               :llm-factory llm-factory
                               :synchronous-p synchronous-p)))
    (bt:with-lock-held (*acp-servers-lock*)
      (push server *acp-servers*))
    (unwind-protect
         (loop for line = (read-line input nil :eof)
               until (eq line :eof)
               when (plusp (length (string-trim '(#\Space #\Tab #\Return) line)))
                 do (let ((parsed (handler-case (json:parse line :max-string-length nil)
                                    (error (condition)
                                      (acp-send-error server nil -32700 (princ-to-string condition))
                                      nil))))
                      (when parsed
                        (if (hash-table-p parsed)
                            (handler-case (acp-handle-message server parsed)
                              (error (condition)
                                (let ((req-id (gethash "id" parsed)))
                                  (acp-send-error server req-id -32603 (princ-to-string condition)))))
                            (acp-send-error server nil -32600 "JSON-RPC message must be an object.")))))
      (bt:with-lock-held ((acp-state-lock server))
        (maphash (lambda (sid flag)
                   (declare (ignore sid))
                   (when (consp flag)
                     (setf (car flag) t)))
                 (acp-cancel-flags server)))
      (bt:with-lock-held (*acp-servers-lock*)
        (setf *acp-servers* (remove server *acp-servers*))))))

(defun controller-socket-path (state-dir)
  "Return the controller's Unix socket path in project STATE-DIR."
  (format nil "~a/controller.sock" state-dir))

(defun take-controller-lock (state-dir)
  "Take the exclusive lock on STATE-DIR's controller.lock for the life of this process and return
true, or return NIL when another process holds it."
  (let ((fd (posix:open (format nil "~a/controller.lock" state-dir)
                        (logior posix:o-rdwr posix:o-creat) #o600)))
    (handler-case
        (progn
          (posix:fcntl fd posix:f-setlk
                       (make-instance 'posix:flock :type posix:f-wrlck :whence posix:seek-set
                                                   :start 0 :len 0))
          (setf *controller-lock-fd* fd))
      (posix:syscall-error ()
        (posix:close fd)
        nil))))

(defun release-controller-resources ()
  "Unlink the controller socket, stop the worker image, release the controller lock, and close
the listening socket."
  (let ((listener nil)
        (sock-path nil)
        (lock-fd nil))
    (bt:with-lock-held (*controller-state-lock*)
      (setf listener *controller-listener*
            *controller-listener* nil
            sock-path *controller-socket-file*
            *controller-socket-file* nil
            lock-fd *controller-lock-fd*
            *controller-lock-fd* nil))
    (when sock-path
      (ignore-errors (when (probe-file sock-path) (delete-file sock-path))))
    (when *worker-client*
      (ignore-errors (worker-close *worker-client*)))
    (when lock-fd
      (ignore-errors (posix:close lock-fd)))
    (when listener
      (ignore-errors (sb-bsd-sockets:socket-shutdown listener :direction :io))
      (ignore-errors (sb-bsd-sockets:socket-close listener)))))

(defun socket-stream (socket)
  "Return a bidirectional UTF-8 character stream over SOCKET."
  (sb-bsd-sockets:socket-make-stream socket :input t :output t :buffering :full
                                            :element-type 'character
                                            :external-format '(:utf-8 :replacement #\?)))

(defun serve-controller-client (socket llm-factory)
  "Serve one relayed ACP client over SOCKET until it disconnects, then close SOCKET. Shut down
the controller and its image when the last client disconnects."
  (let ((stream (socket-stream socket)))
    (unwind-protect
         (run-acp-server :input stream :output stream :llm-factory llm-factory)
      (ignore-errors (close stream))
      (ignore-errors (sb-bsd-sockets:socket-close socket))
      (let ((stop-p nil))
        (bt:with-lock-held (*controller-state-lock*)
          (when (plusp *controller-clients*)
            (decf *controller-clients*))
          (when (and (zerop *controller-clients*) (not *controller-stopping*))
            (setf *controller-stopping* t
                  stop-p t)))
        (when stop-p
          (release-controller-resources)
          (stop-controller))))))

(defun start-controller (cwd &key llm-factory worker)
  "Become the controller of the project at CWD: take its lock, make WORKER (by default a new
WORKER-CLIENT) the project's image and start it, dump it whenever it is idle, and serve each
connection to the project's controller socket as one ACP client in its own thread until the last
client disconnects or `_image/kill` arrives. Returns the accepting thread, or NIL when another
controller holds the project."
  (let* ((project (fs:realpath-resolve cwd))
         (state (worker-state-directory project))
         (worker (or worker (make-instance 'worker-client :cwd project))))
    (when (take-controller-lock state)
      (let ((path (controller-socket-path state))
            (listener (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
        (when (probe-file path)
          (delete-file path))
        (sb-bsd-sockets:socket-bind listener path)
        (sb-bsd-sockets:socket-listen listener 16)
        (bt:with-lock-held (*controller-state-lock*)
          (setf *controller-clients* 0
                *controller-stopping* nil
                *controller-listener* listener
                *controller-socket-file* path))
        (setf *worker-client* worker)
        (unless *controller-kb*
          (setf *controller-kb* (kb:user-kb-socket-path)))
        (unless *controller-job-manager*
          (let ((project-name (or (car (last (pathname-directory (uiop:ensure-directory-pathname project)))) "default")))
            (setf *controller-job-manager*
                  (open-job-manager (format nil "~a/jobs" state)
                                    :kb *controller-kb*
                                    :kb-context (kb:make-client-context
                                                 :actor "controller"
                                                 :project project-name
                                                 :domain (kb:service-domain-of *controller-kb*)
                                                 :visibility :project
                                                 :provider-disclosable t
                                                 :origin "controller")
                                    :operator-role-map *operator-role-map*))))
        (bt:make-thread (lambda ()
                          (handler-case
                              (unless *controller-stopping*
                                (worker-start worker)
                                (when *controller-stopping*
                                  (worker-close worker)))
                            (error (condition)
                              (format *error-output* "~a~%" condition)
                              (finish-output *error-output*))))
                        :name "cl-ag-image-start")
        (bt:make-thread (lambda ()
                          (dump-when-idle worker (lambda () *controller-stopping*)))
                        :name "cl-ag-idle-dump")
        (bt:make-thread
         (lambda ()
           (handler-case
               (loop for socket = (sb-bsd-sockets:socket-accept listener)
                     while socket
                     do (let ((socket socket)
                              (accepted nil))
                          (bt:with-lock-held (*controller-state-lock*)
                            (unless *controller-stopping*
                              (incf *controller-clients*)
                              (setf accepted t)))
                          (if accepted
                              (bt:make-thread (lambda () (serve-controller-client socket llm-factory))
                                              :name "cl-ag-acp-client")
                              (ignore-errors (sb-bsd-sockets:socket-close socket)))))
             (sb-bsd-sockets:socket-error () nil)))
         :name "cl-ag-controller")))))

(defun connect-controller (state-dir)
  "Return a socket connected to the controller of STATE-DIR's project, or NIL when none answers."
  (let ((socket (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
    (handler-case
        (progn (sb-bsd-sockets:socket-connect socket (controller-socket-path state-dir))
               socket)
      (sb-bsd-sockets:socket-error ()
        (sb-bsd-sockets:socket-close socket)
        nil))))

(defun launch-controller (cwd state-dir)
  "Start `cl-ag --controller --cwd CWD` detached from this process, logging to STATE-DIR's
controller.log."
  (sb-ext:run-program sb-ext:*runtime-pathname* (list "--controller" "--cwd" cwd)
                      :wait nil
                      :directory (uiop:ensure-directory-pathname cwd)
                      :input nil
                      :output (format nil "~a/controller.log" state-dir)
                      :if-output-exists :append
                      :error :output))

(defun stop-controller ()
  "End the controller process at once, after its image has stopped."
  (sb-ext:exit :code 0 :abort t))

(defun kill-controller (cwd)
  "Ask the controller of the project at CWD, over its socket, to dump the image and stop with
it. Returns the decoded JSON-RPC reply, or NIL when no controller answers."
  (let ((socket (connect-controller (worker-state-directory (fs:realpath-resolve cwd)))))
    (when socket
      (let ((stream (socket-stream socket)))
        (unwind-protect
             (progn
               (write-line (json:stringify (json-object "jsonrpc" "2.0" "id" 1
                                                        "method" "_image/kill"))
                           stream)
               (finish-output stream)
               (json:parse (read-line stream)))
          (close stream)
          (sb-bsd-sockets:socket-close socket))))))

(defun copy-lines (from to)
  "Copy lines from stream FROM to stream TO, flushing each, until FROM ends or either fails."
  (ignore-errors
    (loop for line = (read-line from nil)
          while line
          do (write-line line to)
             (finish-output to))))

(defun open-controller (cwd)
  "Return a socket connected to the controller of the project at CWD, first starting the
controller when none answers."
  (let* ((project (fs:realpath-resolve cwd))
         (state (worker-state-directory project)))
    (or (connect-controller state)
        (let ((proc (launch-controller project state))
              (relaunches 20))
          (unwind-protect
               (loop repeat 600
                     do (sleep 0.1)
                        (let ((socket (connect-controller state)))
                          (when socket (return socket)))
                        (when (and proc (not (sb-ext:process-alive-p proc)))
                          (let ((code (sb-ext:process-exit-code proc)))
                            (ignore-errors (sb-ext:process-close proc))
                            (setf proc nil)
                            (if (and (zerop code) (plusp relaunches))
                                (progn
                                  (decf relaunches)
                                  (let ((socket (connect-controller state)))
                                    (when socket (return socket)))
                                  (setf proc (launch-controller project state)))
                                (return nil)))))
            (when (and proc (not (sb-ext:process-alive-p proc)))
              (ignore-errors (sb-ext:process-close proc)))))
        (error 'cl-ag-error
               :format-control "The controller for ~a did not start; see ~a/controller.log."
               :format-arguments (list project state)))))

(defun run-relay (cwd &key (input *standard-input*) (output *standard-output*))
  "Relay ACP lines between INPUT and OUTPUT and the controller of the project at CWD, first
starting the controller when none answers. Returns when either side closes; when the last client
disconnects, the controller stops its image and exits."
  (let* ((socket (open-controller cwd))
         (stream (socket-stream socket)))
    (unwind-protect
         (progn
           (bt:make-thread (lambda ()
                             (copy-lines input stream)
                             (ignore-errors (sb-bsd-sockets:socket-shutdown socket :direction :output)))
                           :name "cl-ag-relay-input")
           (copy-lines stream output))
      (ignore-errors (close stream))
      (ignore-errors (sb-bsd-sockets:socket-close socket)))))
