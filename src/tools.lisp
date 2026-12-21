;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *session-cwd* nil
  "Working directory for relative tool paths in the active session.")

(defvar *session-id* nil
  "Id of the session whose tools run, sent with each evaluation so (CONTEXT) in the image finds
that session's context.")

(defstruct (tool-spec (:conc-name tool-spec-))
  "Single canonical definition for a structured model-callable tool."
  (name "" :type string)
  (description "" :type string)
  (kind "other" :type string)
  (parameters nil)
  (handler nil))

(defun schema-prop (type description &rest extra)
  "Construct a JSON Schema property object of TYPE with DESCRIPTION and EXTRA pairs."
  (apply #'json-object "type" type "description" description extra))

(defun schema-object (properties &optional required)
  "Construct a strict JSON Schema object with PROPERTIES plist and REQUIRED key list."
  (let ((props (make-hash-table :test #'equal)))
    (loop for (key spec) on properties by #'cddr
          do (setf (gethash key props) spec))
    (json-object "type" "object"
                 "properties" props
                 "required" (coerce required 'vector)
                 "additionalProperties" nil)))

(defun resolve-tool-path (path)
  "Resolve relative PATH against *SESSION-CWD* when set, else process CWD."
  (let ((raw (or path ".")))
    (cond
      ((or (zerop (length raw)) (string= raw "."))
       (or *session-cwd* (fs:cwd)))
      ((or (char= (char raw 0) #\/)
           (char= (char raw 0) #\~)
           (char= (char raw 0) #\@))
       raw)
      (*session-cwd*
       (format nil "~a/~a" (string-right-trim "/" *session-cwd*) raw))
      (t raw))))

(defun wrap-tool-text (prefix text &key ok images diff)
  "Truncate TEXT to UTF-8 limits and return a normalized tool execution plist."
  (multiple-value-bind (inline truncated spill)
      (truncate-utf8-with-spill prefix (or text ""))
    (let ((rendered (if (and truncated spill)
                        (format nil "~a~%[Output truncated; full output saved to ~a]" inline spill)
                        inline)))
      (list :ok ok
            :text rendered
            :images images
            :diff diff
            :truncated truncated
            :full-output-path spill))))

(defun image-file-tool (name args)
  "Run file tool NAME in the project's image through DISPATCH-TOOL, with ARGS' path resolved
against *SESSION-CWD*, and return a tool result plist. A successful write or edit carries
:DIFF-ITEMS for the ACP diff view, built from the old and new text the image reported."
  (let ((request (alexandria:copy-hash-table args))
        (path (resolve-tool-path (gethash "path" args))))
    (setf (gethash "path" request) path)
    (multiple-value-bind (text ok images diff change)
        (worker-tool (ensure-worker-client (or *session-cwd* (fs:cwd))) name request)
      (list :ok ok :text text :images images :diff diff :path path
            :diff-items (when (and ok change) (list (list* :path path change)))))))

(defun make-file-tool-specs ()
  "Build the structured read, write, edit, ls, find, and grep tools, which run in the image."
  (list
   (make-tool-spec
    :name "read"
    :kind "read"
    :description "Read text file (1-based offset) or image (image=true)."
    :parameters (schema-object
                 (list "path" (schema-prop "string" "File path.")
                       "offset" (schema-prop "integer" "1-based start line." "minimum" 1)
                       "limit" (schema-prop "integer" "Max lines." "minimum" 1 "maximum" 10000)
                       "image" (schema-prop "boolean" "Read image file."))
                 '("path"))
    :handler (lambda (args) (image-file-tool "read" args)))
   (make-tool-spec
    :name "write"
    :kind "edit"
    :description "Write UTF-8 file, creating parent dirs and preserving links/mode."
    :parameters (schema-object
                 (list "path" (schema-prop "string" "File path.")
                       "content" (schema-prop "string" "UTF-8 content."))
                 '("path" "content"))
    :handler (lambda (args) (image-file-tool "write" args)))
   (make-tool-spec
    :name "edit"
    :kind "edit"
    :description "Apply exact unique disjoint replacements and return unified diff."
    :parameters (schema-object
                 (list "path" (schema-prop "string" "File path.")
                       "edits" (json-object
                                "type" "array"
                                "minItems" 1
                                "items" (schema-object
                                         (list "oldText" (schema-prop "string" "Exact substring." "minLength" 1)
                                               "newText" (schema-prop "string" "Replacement."))
                                         '("oldText" "newText"))))
                 '("path" "edits"))
    :handler (lambda (args) (image-file-tool "edit" args)))
   (make-tool-spec
    :name "ls"
    :kind "read"
    :description "List directory entries."
    :parameters (schema-object
                 (list "path" (schema-prop "string" "Directory (default cwd).")
                       "hidden" (schema-prop "boolean" "Include dotfiles.")
                       "limit" (schema-prop "integer" "Max entries." "minimum" 1 "maximum" 10000)))
    :handler (lambda (args) (image-file-tool "ls" args)))
   (make-tool-spec
    :name "find"
    :kind "search"
    :description "Find paths matching basename glob."
    :parameters (schema-object
                 (list "pattern" (schema-prop "string" "Basename glob.")
                       "path" (schema-prop "string" "Root dir (default cwd).")
                       "hidden" (schema-prop "boolean" "Include hidden.")
                       "maxDepth" (schema-prop "integer" "Max depth." "minimum" 0)
                       "limit" (schema-prop "integer" "Max rows." "minimum" 1 "maximum" 10000))
                 '("pattern"))
    :handler (lambda (args) (image-file-tool "find" args)))
   (make-tool-spec
    :name "grep"
    :kind "search"
    :description "Search text files by regex or literal=true."
    :parameters (schema-object
                 (list "pattern" (schema-prop "string" "Search pattern.")
                       "path" (schema-prop "string" "File or dir (default cwd).")
                       "glob" (schema-prop "string" "Basename glob filter.")
                       "literal" (schema-prop "boolean" "Literal match.")
                       "ignoreCase" (schema-prop "boolean" "Case-insensitive.")
                       "context" (schema-prop "integer" "Context lines." "minimum" 0 "maximum" 1000)
                       "limit" (schema-prop "integer" "Max matches." "minimum" 1 "maximum" 10000)
                       "hidden" (schema-prop "boolean" "Include hidden."))
                 '("pattern"))
    :handler (lambda (args) (image-file-tool "grep" args)))))

(defun authorized-mcp-call (server tool arguments cwd)
  "Call TOOL on configured MCP SERVER with ARGUMENTS once AUTHORIZE-MCP-CALL allows it for CWD,
signalling POLICY-DENIED otherwise, and return the MCP result."
  (unless *mcp-manager*
    (setf *mcp-manager* (load-mcp-config)))
  (multiple-value-bind (allowed audit) (authorize-mcp-call server tool arguments :cwd cwd)
    (unless allowed
      (error 'policy-denied
             :format-control "MCP call blocked (~a): ~a"
             :format-arguments (list (getf audit :decision) (getf audit :reason)))))
  (mcp-call-tool *mcp-manager* server tool arguments))

(defun make-system-tool-specs ()
  "Build the lisp evaluation tool and the MCP tools."
  (list
   (make-tool-spec
    :name "lisp"
    :kind "lisp"
    :description "Eval Common Lisp in the project's shared SBCL image."
    :parameters (schema-object
                 (list "code" (schema-prop "string" "CL form(s).")
                       "timeout" (schema-prop "integer" "Timeout sec (default 60)." "minimum" 1 "maximum" 86400))
                 '("code"))
    :handler (lambda (args)
               (let* ((code (gethash "code" args))
                      (client (ensure-worker-client (or *session-cwd* (fs:cwd)))))
                 (multiple-value-bind (text ok images diff)
                     (worker-eval client
                                  code
                                  :timeout (or (gethash "timeout" args) 60)
                                  :session *session-id*)
                   (list :ok ok :text text :code code :images images :diff diff)))))
   (make-tool-spec
    :name "mcp_search"
    :kind "search"
    :description "List MCP servers or search their tools."
    :parameters (schema-object
                 (list "query" (schema-prop "string" "Keyword; omit to list servers.")
                       "server" (schema-prop "string" "Server name.")))
    :handler (lambda (args)
               (unless *mcp-manager*
                 (setf *mcp-manager* (load-mcp-config)))
               (let ((query (gethash "query" args))
                     (server (gethash "server" args)))
                 (if (and (null query) (null server))
                     (let ((rows (mcp-list-servers *mcp-manager*)))
                       (list :ok t
                             :text (if rows
                                       (format nil "~{~{~a: ~a~}~^~%~}" rows)
                                       "No MCP servers configured.")))
                     (let ((hits (mcp-search-tools *mcp-manager* (or query "") :server-name server)))
                       (wrap-tool-text
                        "cl-ag-mcp"
                        (if hits
                            (format nil "~{~a~^~%~}"
                                    (mapcar (lambda (h)
                                              (format nil "~a/~a: ~a"
                                                      (getf h :server) (getf h :name) (getf h :description)))
                                            hits))
                            "No matching MCP tools.")
                        :ok t))))))
   (make-tool-spec
    :name "mcp_call"
    :kind "other"
    :description "Call tool on configured MCP server."
    :parameters (schema-object
                 (list "server" (schema-prop "string" "MCP server name.")
                       "tool" (schema-prop "string" "Tool name.")
                       "arguments" (json-object "type" "object" "description" "JSON arguments."))
                 '("server" "tool"))
    :handler (lambda (args)
               (let* ((res (authorized-mcp-call (gethash "server" args) (gethash "tool" args)
                                                (gethash "arguments" args)
                                                (or *session-cwd* (fs:cwd))))
                      (is-err (and (hash-table-p res) (gethash "isError" res)))
                      (rendered (if (hash-table-p res) (json:stringify res) (princ-to-string res))))
                 (wrap-tool-text "cl-ag-mcp" rendered :ok (not is-err)))))))

(defun make-agent-tool-specs ()
  "Build model-callable tools for launching, inspecting, and cancelling bounded isolated agent jobs.
Never included in child read-only investigator tool scopes (preventing recursive spawning)."
  (list
   (make-tool-spec
    :name "spawn_agent"
    :kind "agent"
    :description "Launch a bounded, isolated read-only investigator job and return its handle (jobId, attemptId, status)."
    :parameters (schema-object
                 (list "objective" (schema-prop "string" "Focused investigation goal.")
                       "role" (schema-prop "string" "Role name (default: investigator).")
                       "workId" (schema-prop "string" "Optional work ID for exclusive ownership.")
                       "inputs" (json-object "type" "array" "items" (schema-prop "string" "Immutable input ID.")
                                             "description" "Versioned input IDs.")
                       "checks" (json-object "type" "array" "items" (schema-prop "string" "Check name.")
                                             "description" "Required verification check names.")
                       "maxCalls" (schema-prop "integer" "Optional call cap." "minimum" 1 "maximum" 32)
                       "seconds" (schema-prop "integer" "Optional time cap in seconds." "minimum" 5 "maximum" 3600)
                       "runId" (schema-prop "string" "Optional shared run ID; omit for an isolated per-job run budget."))
                 '("objective"))
    :handler (lambda (args)
               (if (null *controller-job-manager*)
                   (list :ok nil :text "Job manager not active.")
                   (let* ((inputs-v (gethash "inputs" args))
                          (checks-v (gethash "checks" args))
                          (run-id (or (gethash "runId" args)
                                      (format nil "run-agent-~d-~d"
                                              (get-universal-time)
                                              (random 1000000))))
                          (handle (funcall 'start-agent-job
                                           *controller-job-manager*
                                           :objective (gethash "objective" args)
                                           :cwd (or *session-cwd* (fs:cwd))
                                           :work-id (gethash "workId" args)
                                           :parent-id *session-id*
                                           :run-id run-id
                                           :role (or (gethash "role" args) "investigator")
                                           :mode :read-only
                                           :inputs (when (vectorp inputs-v) (coerce inputs-v 'list))
                                           :checks (when (vectorp checks-v) (coerce checks-v 'list))
                                           :max-calls (gethash "maxCalls" args)
                                           :seconds (gethash "seconds" args))))
                     (list :ok t :text (sexp->string handle))))))
   (make-tool-spec
    :name "job_status"
    :kind "read"
    :description "Inspect status/result of one independent agent job by jobId, or list all jobs if omitted."
    :parameters (schema-object
                 (list "jobId" (schema-prop "string" "Optional job ID; omit to list all jobs.")))
    :handler (lambda (args)
               (let ((jid (gethash "jobId" args)))
                 (if (and (stringp jid) (plusp (length jid)))
                     (let ((data (funcall 'get-job-status *controller-job-manager* jid)))
                       (if data
                           (list :ok t :text (sexp->string data))
                           (list :ok nil :text (format nil "Unknown jobId: ~a" jid))))
                     (list :ok t :text (sexp->string (funcall 'list-jobs *controller-job-manager*)))))))
   (make-tool-spec
    :name "job_cancel"
    :kind "other"
    :description "Cancel a running independent agent job cleanly without affecting sibling jobs."
    :parameters (schema-object
                 (list "jobId" (schema-prop "string" "Job ID to cancel."))
                 '("jobId"))
    :handler (lambda (args)
               (let* ((jid (gethash "jobId" args))
                      (ok (funcall 'cancel-job *controller-job-manager* jid)))
                 (list :ok (not (null ok))
                       :text (if ok (format nil "Cancelled job ~a." jid)
                                 (format nil "Unknown jobId: ~a" jid))))))))

(defun tool-kb-context (&key (for-provider t))
  "Build connection-derived KB client context for model-invoked KB tools."
  (let* ((cwd (or *session-cwd* (fs:cwd)))
         (project (or (car (last (pathname-directory (uiop:ensure-directory-pathname cwd)))) "default")))
    (kb:make-client-context :actor (or *session-id* "session")
                            :project project
                            :domain (kb:service-domain-of *controller-kb*)
                            :allowed-projects (list project "instructions" "default")
                            :visibility :project
                            :provider-disclosable t
                            :for-provider for-provider
                            :origin "agent-tool")))

(defun make-kb-tool-specs ()
  "Build model-callable tools for querying, observing, and explaining claims in the shared KB.
Enforces connection-derived provenance and provider-disclosure visibility."
  (list
   (make-tool-spec
    :name "kb_query"
    :kind "search"
    :description "Query the shared knowledge base (lookup claims, search wiki entries, or check KB status)."
    :parameters (schema-object
                 (list "query" (schema-prop "string" "Optional substring query across headings/values/sources.")
                       "subject" (schema-prop "string" "Optional exact subject IRI.")
                       "predicate" (schema-prop "string" "Optional compact predicate (e.g. earl:outcome, prov:used, org:heading).")
                       "project" (schema-prop "string" "Optional project filter.")
                       "limit" (schema-prop "integer" "Max results (default 25)." "minimum" 1 "maximum" 100)))
    :handler (lambda (args)
               (let* ((ctx (tool-kb-context :for-provider t))
                      (q (gethash "query" args))
                      (lim (or (gethash "limit" args) 25))
                      (res (if (and (stringp q) (plusp (length q)))
                               (funcall 'kb-wiki-query *controller-kb* ctx
                                        :query q
                                        :project (gethash "project" args)
                                        :predicate (gethash "predicate" args)
                                        :limit lim)
                               (kb:client-request
                                *controller-kb*
                                (list :v 1 :op :lookup
                                      :request (format nil "tool-lu-~d" (get-universal-time))
                                      :data (list :subject (gethash "subject" args)
                                                  :predicate (gethash "predicate" args)
                                                  :project (gethash "project" args)
                                                  :limit lim))
                                ctx))))
                 (wrap-tool-text "cl-ag-kb" (sexp->string res) :ok (null (getf res :error))))))
   (make-tool-spec
    :name "kb_observe"
    :kind "edit"
    :description "Publish one validated v1 observation claim to the shared KB (actor/project/origin are service-derived)."
    :parameters (schema-object
                 (list "subject" (schema-prop "string" "Entity ID or canonical IRI.")
                       "predicate" (schema-prop "string" "Compact vocabulary predicate (e.g. earl:outcome, prov:used).")
                       "object" (schema-prop "string" "Entity ID/IRI or literal value.")
                       "literal" (schema-prop "boolean" "True when object is a string literal rather than an entity IRI.")
                       "source" (schema-prop "string" "Source identifier (e.g. verifier name or file).")
                       "revision" (schema-prop "string" "Source revision or commit SHA.")
                       "environment" (schema-prop "string" "Execution environment identifier."))
                 '("subject" "predicate" "object" "source" "revision" "environment"))
    :handler (lambda (args)
               (let* ((ctx (tool-kb-context :for-provider t))
                      (obj (if (gethash "literal" args)
                               (list :literal (gethash "object" args) :datatype "xsd:string")
                               (gethash "object" args)))
                      (req-id (format nil "tool-obs-~a-~d"
                                      (subseq (sha256-hex (format nil "~a|~a|~a|~a"
                                                                  (gethash "subject" args)
                                                                  (gethash "predicate" args)
                                                                  (gethash "object" args)
                                                                  (gethash "revision" args)))
                                              0 12)
                                      (get-universal-time)))
                      (res (kb:client-request
                            *controller-kb*
                            (list :v 1 :op :observe :request req-id
                                  :data (list :attempt (or *session-id* "session")
                                              :subject (gethash "subject" args)
                                              :predicate (gethash "predicate" args)
                                              :object obj
                                              :source (gethash "source" args)
                                              :revision (gethash "revision" args)
                                              :environment (gethash "environment" args)
                                              :at (iso-timestamp)))
                            ctx)))
                 (list :ok (null (getf res :error)) :text (sexp->string res)))))
   (make-tool-spec
    :name "kb_explain"
    :kind "read"
    :description "Explain a KB claim by ID (returns conclusion by default; set expand=true for premises, rule, and disputes)."
    :parameters (schema-object
                 (list "claim" (schema-prop "string" "Claim ID (e.g. c1).")
                       "expand" (schema-prop "boolean" "Expand full premises, rule version, and disputes."))
                 '("claim"))
    :handler (lambda (args)
               (let* ((ctx (tool-kb-context :for-provider t))
                      (res (kb:client-request
                            *controller-kb*
                            (list :v 1 :op :explain
                                  :request (format nil "tool-ex-~a-~d" (gethash "claim" args) (get-universal-time))
                                  :data (list :claim (gethash "claim" args)
                                              :expand (not (null (gethash "expand" args)))))
                            ctx)))
                 (list :ok (null (getf res :error)) :text (sexp->string res)))))
   (make-tool-spec
    :name "kb_knowledge_get"
    :kind "search"
    :description "Retrieve structured knowledge entries (instructions, policies, memories, skills) from the KB by subject IRI, scope, kind, or keyword query."
    :parameters (schema-object
                 (list "subject" (schema-prop "string" "Exact knowledge subject IRI (e.g. urn:cl-ag:knowledge:global:data-handling).")
                       "scope" (schema-prop "string" "Scope/project filter (e.g. global, guix-config, cl-ag).")
                       "kind" (schema-prop "string" "Kind filter (policy, instruction, feedback, project, reference, user, skill).")
                       "priority" (schema-prop "string" "Priority filter (always or index).")
                       "query" (schema-prop "string" "Case-insensitive substring search across title, description, and body.")
                       "includeBody" (schema-prop "boolean" "Include full Markdown body (default true).")
                       "limit" (schema-prop "integer" "Max entries (default 20)." "minimum" 1 "maximum" 100)))
    :handler (lambda (args)
               (let* ((ctx (tool-kb-context :for-provider t))
                      (inc-body (if (nth-value 1 (gethash "includeBody" args))
                                    (not (null (gethash "includeBody" args)))
                                    t))
                      (res (kb-knowledge-search *controller-kb* ctx
                                                :scope (gethash "scope" args)
                                                :subject (gethash "subject" args)
                                                :kind (gethash "kind" args)
                                                :priority (gethash "priority" args)
                                                :query (gethash "query" args)
                                                :include-body inc-body
                                                :limit (or (gethash "limit" args) 20))))
                 (wrap-tool-text "cl-ag-kb" (sexp->string res) :ok t))))
   (make-tool-spec
    :name "kb_knowledge_put"
    :kind "edit"
    :description "Store or update a structured knowledge entry (policy, instruction, memory, reference, or skill) in the shared KB instead of editing AGENTS.md or memory files."
    :parameters (schema-object
                 (list "scope" (schema-prop "string" "Scope/project slug (e.g. global, cl-ag, guix-config).")
                       "slug" (schema-prop "string" "Short stable slug identifier within scope.")
                       "kind" (schema-prop "string" "One of: policy, instruction, feedback, project, reference, user, skill.")
                       "priority" (schema-prop "string" "always (inject into Turn-0 system prompt) or index (compact summary in <kb_context>).")
                       "title" (schema-prop "string" "Concise entry title.")
                       "description" (schema-prop "string" "Optional one-line summary for index rendering.")
                       "body" (schema-prop "string" "Full Markdown content of the knowledge entry.")
                       "source" (schema-prop "string" "Optional provenance source label."))
                 '("scope" "slug" "kind" "title" "body"))
    :handler (lambda (args)
               (let* ((ctx (tool-kb-context :for-provider t))
                      (res (kb-knowledge-put *controller-kb* ctx
                                             :scope (gethash "scope" args)
                                             :slug (gethash "slug" args)
                                             :kind (gethash "kind" args)
                                             :priority (or (gethash "priority" args) "index")
                                             :title (gethash "title" args)
                                             :description (gethash "description" args)
                                             :body (gethash "body" args)
                                             :source (or (gethash "source" args) "agent-session")
                                             :revision (iso-timestamp))))
                 (list :ok t :text (sexp->string res)))))))

(defun default-tools ()
  "Return the active TOOL-SPEC list: *TOOL-SCOPE* when set, else the nine standard tools
(without MCP tools when no MCP server is configured), plus controller agent/KB tools when active."
  (let ((specs (or *tool-scope*
                   (append (make-file-tool-specs)
                           (make-system-tool-specs)
                           (when *controller-job-manager* (make-agent-tool-specs))
                           (when *controller-kb* (make-kb-tool-specs))))))
    (if (and (null *tool-scope*)
             *mcp-manager*
             (zerop (hash-table-count (mcp-servers *mcp-manager*))))
        (remove-if (lambda (spec)
                     (member (tool-spec-name spec) '("mcp_search" "mcp_call") :test #'string=))
                   specs)
        specs)))

(defun tool-schemas (specs)
  "Convert TOOL-SPEC list SPECS into LLM tool schema plists."
  (loop for spec in specs
        collect (list :name (tool-spec-name spec)
                      :description (tool-spec-description spec)
                      :parameters (tool-spec-parameters spec))))

(defun find-tool-spec (name specs)
  "Find TOOL-SPEC named NAME in SPECS, or return NIL."
  (find name specs :key #'tool-spec-name :test #'string=))

(defun execute-tool (name arguments specs &key (iteration 0))
  "Run tool NAME with JSON hash-table ARGUMENTS through Jaz-style hooks and return a result plist."
  (let ((spec (find-tool-spec name specs)))
    (unless spec
      (return-from execute-tool
        (list :ok nil :text (format nil "Unknown tool: ~a" name))))
    (let ((enter-effects (dispatch-hooks :tool-call :enter
                                         (list :name name :arguments arguments)
                                         :iteration iteration)))
      (dolist (eff enter-effects)
        (case (hook-effect-kind eff)
          (:veto
           (let ((res (list :ok nil :text (format nil "Tool vetoed: ~a" (hook-effect-payload eff)))))
             (dispatch-hooks :tool-call :exit (list :name name :result res) :iteration iteration)
             (return-from execute-tool res)))
          (:abort
           (error 'agent-aborted :format-control "~a"
                                 :format-arguments (list (hook-effect-payload eff)))))))
    (let ((send-effects (dispatch-hooks :tool-call :send
                                        (list :name name :arguments arguments)
                                        :iteration iteration)))
      (dolist (eff send-effects)
        (when (eq (hook-effect-kind eff) :supply-result)
          (let ((supplied (hook-effect-payload eff)))
            (dispatch-hooks :tool-call :exit (list :name name :result supplied) :iteration iteration)
            (return-from execute-tool supplied)))))
    (let ((result
            (handler-case
                (funcall (tool-spec-handler spec) (or arguments (make-hash-table :test #'equal)))
              (agent-aborted (c) (error c))
              (budget-exceeded (c) (error c))
              (error (condition)
                (list :ok nil :text (format nil "ERROR (~a): ~a" name condition))))))
      (dolist (eff (dispatch-hooks :tool-call :complete
                                   (list :name name :arguments arguments :result result)
                                   :iteration iteration))
        (when (eq (hook-effect-kind eff) :modify-result)
          (setf result (hook-effect-payload eff))))
      (dispatch-hooks :tool-call :exit
                      (list :name name :result result)
                      :iteration iteration)
      result)))
