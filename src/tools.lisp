;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *session-cwd* nil
  "Working directory for relative tool paths in the active session.")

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

(defun format-lines-limited (lines limit)
  "Render at most LIMIT result LINES with an explicit truncation notice."
  (if lines
      (let* ((shown (subseq lines 0 (min limit (length lines))))
             (tail (if (> (length lines) limit)
                       (format nil "[Results limited to ~d rows; narrow the query or raise limit.]~%" limit)
                       "")))
        (format nil "~{~a~%~}~a" shown tail))
      "No results."))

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

(defun make-file-tool-specs ()
  "Build structured read, write, edit, ls, find, and grep tools backed by :cl-ag-fs helpers."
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
    :handler (lambda (args)
               (let ((path (resolve-tool-path (gethash "path" args)))
                     (offset (or (gethash "offset" args) 1))
                     (limit (or (gethash "limit" args) 2000))
                     (image (gethash "image" args)))
                 (if image
                     (let ((img (fs:read-image path)))
                       (list :ok t
                             :text (format nil "#<IMAGE ~a ~d bytes ~a>"
                                           (getf (rest img) :mime-type)
                                           (getf (rest img) :bytes)
                                           (getf (rest img) :path))
                             :images (list (list :mime-type (getf (rest img) :mime-type)
                                                 :data (getf (rest img) :data)))))
                     (wrap-tool-text "cl-ag-read"
                                     (fs:read-file path :offset offset :limit limit)
                                     :ok t)))))
   (make-tool-spec
    :name "write"
    :kind "edit"
    :description "Write UTF-8 file, creating parent dirs and preserving links/mode."
    :parameters (schema-object
                 (list "path" (schema-prop "string" "File path.")
                       "content" (schema-prop "string" "UTF-8 content."))
                 '("path" "content"))
    :handler (lambda (args)
               (let* ((path (resolve-tool-path (gethash "path" args)))
                      (content (gethash "content" args))
                      (old-text (when (probe-file path)
                                  (ignore-errors (uiop:read-file-string path)))))
                 (fs:write-file path content)
                 (list :ok t
                       :text (format nil "Wrote ~a." path)
                       :diff-items (list (list :path path
                                               :old-text old-text
                                               :new-text content))))))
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
    :handler (lambda (args)
               (let* ((path (resolve-tool-path (gethash "path" args)))
                      (old-text (when (probe-file path)
                                  (ignore-errors (uiop:read-file-string path))))
                      (edits-vec (gethash "edits" args))
                      (pairs (loop for item across edits-vec
                                   collect (cons (gethash "oldText" item)
                                                 (gethash "newText" item))))
                      (res (fs:edit-file* path pairs))
                      (diff (getf res :diff))
                      (new-text (when (probe-file path)
                                  (ignore-errors (uiop:read-file-string path)))))
                 (append (wrap-tool-text "cl-ag-edit" diff :ok t :diff diff)
                         (when (stringp new-text)
                           (list :diff-items (list (list :path path
                                                         :old-text old-text
                                                         :new-text new-text))))))))
   (make-tool-spec
    :name "ls"
    :kind "read"
    :description "List directory entries."
    :parameters (schema-object
                 (list "path" (schema-prop "string" "Directory (default cwd).")
                       "hidden" (schema-prop "boolean" "Include dotfiles.")
                       "limit" (schema-prop "integer" "Max entries." "minimum" 1 "maximum" 10000)))
    :handler (lambda (args)
               (let* ((path (resolve-tool-path (gethash "path" args)))
                      (hidden (gethash "hidden" args))
                      (limit (or (gethash "limit" args) 500)))
                 (wrap-tool-text "cl-ag-ls"
                                 (format-lines-limited (fs:ls path :all hidden) limit)
                                 :ok t))))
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
    :handler (lambda (args)
               (let* ((path (resolve-tool-path (gethash "path" args)))
                      (pattern (gethash "pattern" args))
                      (hidden (gethash "hidden" args))
                      (max-depth (gethash "maxDepth" args))
                      (limit (or (gethash "limit" args) 500)))
                 (wrap-tool-text "cl-ag-find"
                                 (format-lines-limited
                                  (fs:find-files path :name pattern :hidden hidden
                                                      :max-depth max-depth :limit (1+ limit))
                                  limit)
                                 :ok t))))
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
    :handler (lambda (args)
               (let* ((path (resolve-tool-path (gethash "path" args)))
                      (limit (or (gethash "limit" args) 200)))
                 (wrap-tool-text "cl-ag-grep"
                                 (format-lines-limited
                                  (fs:grep (gethash "pattern" args) path
                                           :glob (gethash "glob" args)
                                           :fixed (gethash "literal" args)
                                           :ignore-case (gethash "ignoreCase" args)
                                           :context (or (gethash "context" args) 0)
                                           :limit (1+ limit)
                                           :hidden (gethash "hidden" args))
                                  limit)
                                 :ok t))))))

(defun make-system-tool-specs ()
  "Build the lisp evaluation tool and the MCP tools."
  (list
   (make-tool-spec
    :name "lisp"
    :kind "other"
    :description "Eval Common Lisp in the project's shared SBCL image."
    :parameters (schema-object
                 (list "code" (schema-prop "string" "CL form(s).")
                       "timeout" (schema-prop "integer" "Timeout sec (default 60)." "minimum" 1 "maximum" 86400)
                       "reset" (schema-prop "boolean" "Restart image first."))
                 '("code"))
    :handler (lambda (args)
               (let ((client (ensure-worker-client (or *session-cwd* (fs:cwd)))))
                 (multiple-value-bind (text ok images diff)
                     (worker-eval client
                                  (gethash "code" args)
                                  :timeout (or (gethash "timeout" args) 60)
                                  :reset (gethash "reset" args))
                   (list :ok ok :text text :images images :diff diff)))))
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
               (unless *mcp-manager*
                 (setf *mcp-manager* (load-mcp-config)))
               (let ((server (gethash "server" args))
                     (tool (gethash "tool" args))
                     (tool-args (gethash "arguments" args)))
                 (multiple-value-bind (allowed audit)
                     (authorize-mcp-call server tool tool-args :cwd (or *session-cwd* (fs:cwd)))
                   (unless allowed
                     (error 'policy-denied
                            :format-control "MCP call blocked (~a): ~a"
                            :format-arguments (list (getf audit :decision) (getf audit :reason)))))
                 (let* ((res (mcp-call-tool *mcp-manager* server tool tool-args))
                        (is-err (and (hash-table-p res) (gethash "isError" res)))
                        (rendered (if (hash-table-p res) (json:stringify res) (princ-to-string res))))
                   (wrap-tool-text "cl-ag-mcp" rendered :ok (not is-err))))))))

(defun default-tools ()
  "Return the active TOOL-SPEC list: *TOOL-SCOPE* when set, else the nine standard tools,
without the MCP tools when no MCP server is configured."
  (let ((specs (or *tool-scope*
                   (append (make-file-tool-specs) (make-system-tool-specs)))))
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
