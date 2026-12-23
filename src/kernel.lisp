;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defparameter *reasoning-effort-levels*
  '(("off" "Off" "Do not request explicit reasoning effort.")
    ("minimal" "Minimal" "Minimal reasoning effort.")
    ("low" "Low" "Low reasoning effort.")
    ("medium" "Medium" "Balanced reasoning effort.")
    ("high" "High" "High reasoning effort.")
    ("xhigh" "XHigh" "Maximum reasoning effort."))
  "Supported reasoning effort levels as (VALUE NAME DESCRIPTION) triples.")

(defstruct (agent-session (:conc-name session-))
  "Persistent conversation state shared across turns in CLI or ACP mode. IMAGE-CONTEXT holds the
serialized messages last stored as this session's context in the image, so an edit made there
can be told apart."
  (id "" :type string)
  (parent-id nil)
  (cwd "" :type string)
  (model *default-model* :type string)
  (reasoning-effort *default-reasoning-effort* :type string)
  (title "" :type string)
  (system-prompt "" :type string)
  (system-prompt-mode "append" :type string)
  (autocompact-p t :type boolean)
  (messages nil :type list)
  (input-tokens 0 :type integer)
  (output-tokens 0 :type integer)
  (thought-tokens 0 :type integer)
  (cached-tokens 0 :type integer)
  (cost-usd 0.0d0 :type real)
  (last-input-tokens 0 :type integer)
  (frozen-kb-block nil)
  (frozen-kb-seq 0 :type integer)
  (image-context nil :type list)
  (created-at (iso-timestamp) :type string)
  (updated-at (iso-timestamp) :type string))

(defun normalize-cwd-path (path)
  "Normalize directory PATH string or pathname by removing trailing slashes except root."
  (let ((raw (cond ((pathnamep path) (namestring path))
                   ((stringp path) path)
                   (t ""))))
    (if (or (zerop (length raw)) (string= raw "/"))
        raw
        (let ((trimmed (string-right-trim "/" raw)))
          (if (zerop (length trimmed)) "/" trimmed)))))

(defun single-line-preview (text &optional (max-len 80))
  "Collapse whitespace in TEXT into a single line truncated to MAX-LEN characters."
  (let* ((collapsed (re:regex-replace-all "\\s+" (or text "") " "))
         (trimmed (string-trim '(#\Space) collapsed)))
    (if (> (length trimmed) max-len)
        (format nil "~a..." (subseq trimmed 0 (max 0 (- max-len 3))))
        trimmed)))

(defun sanitize-session-title (text)
  "Collapse whitespace in TEXT and truncate to a single-line session title."
  (single-line-preview text 80))

(defun derive-session-title (messages)
  "Derive a display title from the first nonempty user message in MESSAGES."
  (loop for msg in messages
        when (eq (getf msg :role) :user)
          do (let ((title (sanitize-session-title (getf msg :content))))
               (when (plusp (length title))
                 (return title)))
        finally (return "")))

(defun valid-reasoning-effort-p (value)
  "Return T when VALUE names a supported reasoning effort level."
  (and (stringp value)
       (not (null (assoc value *reasoning-effort-levels* :test #'string-equal)))))

(defun state-directory ()
  "Return cl-ag's persistent state directory under XDG_STATE_HOME or ~/.local/state."
  (let ((base (or (posix:getenv "XDG_STATE_HOME")
                  (format nil "~a/.local/state" (or (posix:getenv "HOME") "/tmp")))))
    (format nil "~a/cl-ag/sessions/" (string-right-trim "/" base))))

(defun generate-session-id ()
  "Generate a unique session identifier from timestamp, PID, and random suffix."
  (format nil "sess-~d-~d-~36r"
          (get-universal-time) (posix:getpid) (random (expt 36 6) (make-random-state t))))

(defun make-session (&key cwd (model *default-model*)
                          (reasoning-effort *default-reasoning-effort*) (title "")
                          (system-prompt "") (system-prompt-mode "append")
                          (autocompact-p t) parent-id id)
  "Create a new AGENT-SESSION rooted at CWD with MODEL and REASONING-EFFORT."
  (let ((now (iso-timestamp)))
    (make-agent-session
     :id (or id (generate-session-id))
     :parent-id parent-id
     :cwd (normalize-cwd-path (or cwd (fs:cwd)))
     :model model
     :reasoning-effort (if (valid-reasoning-effort-p reasoning-effort)
                           (string-downcase reasoning-effort)
                           *default-reasoning-effort*)
     :title (sanitize-session-title title)
     :system-prompt (or system-prompt "")
     :system-prompt-mode (if (and (stringp system-prompt-mode) (plusp (length system-prompt-mode)))
                             (string-downcase system-prompt-mode)
                             "append")
     :autocompact-p (not (null autocompact-p))
     :created-at now
     :updated-at now)))

(defparameter *session-id-scanner*
  (re:create-scanner "^sess-[0-9a-zA-Z-]+$")
  "Scanner matching valid persistent cl-ag session identifiers.")

(defun valid-session-id-p (session-id)
  "Return true when SESSION-ID is a safe, well-formed cl-ag session identifier."
  (and (stringp session-id)
       (not (null (re:scan *session-id-scanner* session-id)))))

(defun session-file-path (session-id)
  "Return the S-expression file path storing SESSION-ID after validating its format."
  (unless (valid-session-id-p session-id)
    (error 'cl-ag-error
           :format-control "Invalid sessionId: ~s"
           :format-arguments (list session-id)))
  (format nil "~a~a.sexp" (state-directory) session-id))

(defun serialize-message-for-disk (message)
  "Convert conversation MESSAGE plist into a readable, serializable plist."
  (let ((role (getf message :role)))
    (cond
      ((eq role :assistant)
       (list :role :assistant
             :content (or (getf message :content) "")
             :reasoning (or (getf message :reasoning) "")
             :tool-calls (loop for call in (getf message :tool-calls)
                               collect (list :id (tool-call-id call)
                                             :name (tool-call-name call)
                                             :arguments-json (tool-call-arguments-json call)))))
      ((eq role :tool-result)
       (list :role :tool-result
             :tool-call-id (getf message :tool-call-id)
             :ok (if (member :ok message) (not (null (getf message :ok))) t)
             :content (or (getf message :content) "")))
      (t
       (list :role role
             :tool-call-id (getf message :tool-call-id)
             :content (or (getf message :content) ""))))))

(defun deserialize-message-from-disk (plist)
  "Reconstruct a conversation message plist from its serialized S-expression PLIST."
  (cond
    ((eq (getf plist :role) :assistant)
     (list :role :assistant
           :content (or (getf plist :content) "")
           :reasoning (or (getf plist :reasoning) "")
           :tool-calls (loop for tc in (getf plist :tool-calls)
                             collect (make-tool-call-item
                                      :id (getf tc :id)
                                      :name (getf tc :name)
                                      :arguments-json (or (getf tc :arguments-json) "{}")
                                      :arguments (parse-tool-arguments-safe
                                                  (getf tc :arguments-json))))))
    ((eq (getf plist :role) :tool-result)
     (list :role :tool-result
           :tool-call-id (getf plist :tool-call-id)
           :ok (if (member :ok plist) (not (null (getf plist :ok))) t)
           :content (or (getf plist :content) "")))
    (t plist)))

(defun session-save (session &optional path)
  "Atomically save AGENT-SESSION to PATH (or its default state file)."
  (let* ((fs::*bypass-guards* t)
         (target (or path (session-file-path (session-id session))))
         (now (iso-timestamp)))
    (setf (session-updated-at session) now
          (session-cwd session) (normalize-cwd-path (session-cwd session)))
    (when (zerop (length (session-title session)))
      (setf (session-title session) (derive-session-title (session-messages session))))
    (let ((payload (list :id (session-id session)
                         :parent-id (session-parent-id session)
                         :cwd (session-cwd session)
                         :model (session-model session)
                         :reasoning-effort (session-reasoning-effort session)
                         :title (session-title session)
                         :system-prompt (session-system-prompt session)
                         :system-prompt-mode (session-system-prompt-mode session)
                         :autocompact-p (session-autocompact-p session)
                         :input-tokens (session-input-tokens session)
                         :output-tokens (session-output-tokens session)
                         :thought-tokens (session-thought-tokens session)
                         :cached-tokens (session-cached-tokens session)
                         :cost-usd (coerce (session-cost-usd session) 'double-float)
                         :last-input-tokens (session-last-input-tokens session)
                         :frozen-kb-block (session-frozen-kb-block session)
                         :frozen-kb-seq (session-frozen-kb-seq session)
                         :created-at (session-created-at session)
                         :updated-at (session-updated-at session)
                         :messages (mapcar #'serialize-message-for-disk (session-messages session)))))
      (fs:write-file target
                     (with-standard-io-syntax
                       (let ((*print-pretty* t)
                             (*print-readably* nil))
                         (format nil "~s~%" payload))))
      target)))

(defun session-load (id-or-path)
  "Load a saved AGENT-SESSION by session ID or file path with *READ-EVAL* disabled."
  (let* ((fs::*bypass-guards* t)
         (path (if (probe-file id-or-path) id-or-path (session-file-path id-or-path)))
         (data (with-open-file (in path :direction :input :external-format :utf-8)
                 (let ((*read-eval* nil))
                   (read in))))
         (messages (mapcar #'deserialize-message-from-disk (getf data :messages)))
         (created (or (getf data :created-at) (iso-timestamp)))
         (raw-title (getf data :title))
         (title (if (and (stringp raw-title) (plusp (length raw-title)))
                    raw-title
                    (derive-session-title messages)))
         (effort (getf data :reasoning-effort))
         (autocompact (if (member :autocompact-p data)
                          (not (null (getf data :autocompact-p)))
                          t)))
    (make-agent-session
     :id (getf data :id)
     :parent-id (getf data :parent-id)
     :cwd (normalize-cwd-path (or (getf data :cwd) ""))
     :model (or (getf data :model) *default-model*)
     :reasoning-effort (if (valid-reasoning-effort-p effort)
                           (string-downcase effort)
                           *default-reasoning-effort*)
     :title title
     :system-prompt (or (getf data :system-prompt) "")
     :system-prompt-mode (or (getf data :system-prompt-mode) "append")
     :autocompact-p autocompact
     :input-tokens (or (getf data :input-tokens) 0)
     :output-tokens (or (getf data :output-tokens) 0)
     :thought-tokens (or (getf data :thought-tokens) 0)
     :cached-tokens (or (getf data :cached-tokens) 0)
     :cost-usd (if (realp (getf data :cost-usd))
                   (coerce (getf data :cost-usd) 'double-float)
                   0.0d0)
     :last-input-tokens (or (getf data :last-input-tokens) 0)
     :frozen-kb-block (getf data :frozen-kb-block)
     :frozen-kb-seq (or (getf data :frozen-kb-seq) 0)
     :created-at created
     :updated-at (or (getf data :updated-at) created)
     :messages messages)))

(defun session-load-by-id (session-id)
  "Load a saved AGENT-SESSION strictly by validated SESSION-ID from STATE-DIRECTORY."
  (session-load (session-file-path session-id)))

(defun session-fork (source &key cwd (save t))
  "Create and return a new AGENT-SESSION branching from SOURCE's history with zeroed usage counters.
When SAVE is true, persist the forked session immediately."
  (let* ((now (iso-timestamp))
         (forked (make-agent-session
                  :id (generate-session-id)
                  :parent-id (session-id source)
                  :cwd (normalize-cwd-path (if (and (stringp cwd) (plusp (length cwd)))
                                               cwd
                                               (session-cwd source)))
                  :model (session-model source)
                  :reasoning-effort (session-reasoning-effort source)
                  :title (session-title source)
                  :system-prompt (session-system-prompt source)
                  :system-prompt-mode (session-system-prompt-mode source)
                  :autocompact-p (session-autocompact-p source)
                  :input-tokens 0
                  :output-tokens 0
                  :thought-tokens 0
                  :cached-tokens 0
                  :cost-usd 0.0d0
                  :last-input-tokens (session-last-input-tokens source)
                  :frozen-kb-block (session-frozen-kb-block source)
                  :frozen-kb-seq (session-frozen-kb-seq source)
                  :created-at now
                  :updated-at now
                  :messages (copy-list (session-messages source)))))
    (when save
      (session-save forked))
    forked))

(defun session-delete (session-id)
  "Delete the saved session file for validated SESSION-ID from STATE-DIRECTORY, returning T when removed."
  (when (valid-session-id-p session-id)
    (let* ((fs::*bypass-guards* t)
           (path (session-file-path session-id)))
      (when (probe-file path)
        (delete-file path)
        t))))

(defun list-saved-sessions (&key cwd)
  "Return saved AGENT-SESSION structs from STATE-DIRECTORY sorted newest-first.
When CWD is non-empty, keep only sessions matching the normalized directory."
  (let* ((dir (state-directory))
         (target-cwd (when (and (stringp cwd) (plusp (length cwd)))
                       (normalize-cwd-path cwd)))
         (pattern (merge-pathnames "*.sexp" (pathname dir)))
         (paths (ignore-errors (directory pattern)))
         (sessions nil))
    (dolist (path paths)
      (let ((session (handler-case (session-load path) (error () nil))))
        (when (and session
                   (stringp (session-id session))
                   (plusp (length (session-id session)))
                   (or (null target-cwd)
                       (string= target-cwd (normalize-cwd-path (session-cwd session)))))
          (push session sessions))))
    (sort sessions #'string> :key #'session-updated-at)))

(defun read-optional-text (path)
  "Return file text at PATH when it exists, else NIL."
  (when (and path (probe-file path))
    (ignore-errors (uiop:read-file-string path))))

(defun parse-skill-file (path)
  "Parse a SKILL.md file at PATH into (:name :description :path :body) or NIL."
  (let ((text (read-optional-text path)))
    (when (and text (plusp (length text)))
      (let ((fallback-name (car (last (pathname-directory (pathname path)))))
            (name nil)
            (description "")
            (body text))
        (when (uiop:string-prefix-p "---" text)
          (let ((end (search (format nil "~%---") text :start2 3)))
            (when end
              (let ((frontmatter (subseq text 3 end)))
                (setf body (string-left-trim '(#\Newline #\Return) (subseq text (+ end 4))))
                (dolist (line (uiop:split-string frontmatter :separator '(#\Newline)))
                  (let ((trimmed (string-trim '(#\Space #\Tab #\Return) line)))
                    (cond
                      ((uiop:string-prefix-p "name:" trimmed)
                       (setf name (string-trim '(#\Space #\Tab #\" #\') (subseq trimmed 5))))
                      ((uiop:string-prefix-p "description:" trimmed)
                       (setf description (string-trim '(#\Space #\Tab #\" #\') (subseq trimmed 12)))))))))))
        (let ((final-name (if (and (stringp name) (plusp (length name))) name fallback-name)))
          (when (and (stringp final-name) (plusp (length final-name)))
            (list :name final-name
                  :description (if (plusp (length description)) description (format nil "Run skill ~a" final-name))
                  :path (namestring path)
                  :body body)))))))

(defun skill-search-roots (cwd)
  "Return ordered directories searched for */SKILL.md skill definitions."
  (let ((home (string-right-trim "/" (or (posix:getenv "HOME") "")))
        (dir (normalize-cwd-path (or cwd (fs:cwd)))))
    (remove nil
            (list (when (plusp (length dir)) (format nil "~a/.agents/skills/" dir))
                  (when (plusp (length dir)) (format nil "~a/.claude/skills/" dir))
                  (when (plusp (length home)) (format nil "~a/.config/cl-ag/skills/" home))
                  (when (plusp (length home)) (format nil "~a/.agents/skills/" home))
                  (when (plusp (length home)) (format nil "~a/.claude/skills/" home))))))

(defun load-available-skills (&optional cwd)
  "Discover installed skills as (:name :description :path :body) plists, deduplicated by name.
KB skills (project scope, then global) take precedence over filesystem */SKILL.md files."
  (let ((seen (make-hash-table :test #'equal))
        (skills nil)
        (effective-cwd (or cwd (fs:cwd))))
    (when (and *controller-kb* (fboundp 'kb-load-skills) (fboundp 'session-kb-provider-context))
      (let* ((proj-scope (and effective-cwd (fboundp 'cwd-project-scope)
                              (funcall 'cwd-project-scope effective-cwd)))
             (kb-ctx (ignore-errors (funcall 'session-kb-provider-context *controller-kb* effective-cwd))))
        (when kb-ctx
          (dolist (skill (funcall 'kb-load-skills *controller-kb* kb-ctx (list proj-scope "global")))
            (let ((name (getf skill :name)))
              (when (and name (not (gethash name seen)))
                (setf (gethash name seen) t)
                (push skill skills)))))))
    (dolist (root (skill-search-roots cwd))
      (dolist (path (ignore-errors (directory (merge-pathnames "*/SKILL.md" (pathname root)))))
        (let ((skill (parse-skill-file path)))
          (when (and skill (not (gethash (getf skill :name) seen)))
            (setf (gethash (getf skill :name) seen) t)
            (push skill skills)))))
    (sort skills #'string< :key (lambda (s) (getf s :name)))))

(defun expand-skill-prompt (prompt-text cwd)
  "Expand a /skill:<name> prompt using the matching SKILL.md body, returning (VALUES TEXT EXPANDED-P)."
  (let ((trimmed (string-trim '(#\Space #\Tab #\Newline) (or prompt-text ""))))
    (if (uiop:string-prefix-p "/skill:" trimmed)
        (let* ((rest (subseq trimmed 7))
               (split-pos (position-if (lambda (c) (member c '(#\Space #\Tab #\Newline))) rest))
               (skill-name (if split-pos (subseq rest 0 split-pos) rest))
               (args (if split-pos (string-trim '(#\Space #\Tab #\Newline) (subseq rest split-pos)) ""))
               (skill (find skill-name (load-available-skills cwd)
                            :key (lambda (s) (getf s :name))
                            :test #'string=)))
          (if skill
              (values (format nil "<skill name=\"~a\" location=\"~a\">~%~a~%</skill>~@[~%~%~a~]"
                              (getf skill :name)
                              (getf skill :path)
                              (getf skill :body)
                              (when (plusp (length args)) args))
                      t)
              (values prompt-text nil)))
        (values prompt-text nil))))

(defun section-body-present-p (snippet container)
  "Return true when SNIPPET's body text (ignoring an optional leading markdown heading) already appears in CONTAINER."
  (when (and (stringp snippet) (stringp container)
             (plusp (length snippet)) (plusp (length container)))
    (let* ((lines (uiop:split-string snippet :separator '(#\Newline)))
           (trimmed-lines (if (and lines (uiop:string-prefix-p "#" (string-left-trim '(#\Space #\Tab) (first lines))))
                              (rest lines)
                              lines))
           (body (string-trim '(#\Space #\Tab #\Newline #\Return)
                              (format nil "~{~a~^~%~}" trimmed-lines))))
      (and (plusp (length body))
           (not (null (search body container)))))))

(defparameter *runtime-description*
  "You are cl-ag, a programmer working in a long-running SBCL image shared by every session on this project, models over ACP and humans over Sly alike. Its functions, packages and state persist between calls and are visible to the others.
Tools: read, write, edit, ls, find and grep for files; lisp evaluates forms in the image, with a timeout of up to 86400 seconds; mcp_search and mcp_call reach configured MCP servers.
There is no shell. Lisp has files, pipes, processes and the network. For host programs that need credentials or host state, such as git push or guix build, call (host-exit '(\"git\" \"push\")) from lisp with an argv list; shells are refused and the call may be denied.
Your conversation is (context), a list of message plists in the image. It is read before each model call; a changed list is used when well formed and reverted otherwise.
A tool result may end with a usage line: turn, context used against the window, tokens, cost and elapsed minutes."
  "Short runtime description that opens the system prompt.")

(defvar *autoinject-kb-context-p* t
  "When true and *CONTROLLER-KB* is active, inject a bounded 512-token project KB context block
into the system prompt at session start (strictly :FOR-PROVIDER T so local-only facts stay out of GPA).")

(defun session-kb-context-block (cwd)
  "Return (VALUES XML-BLOCK SEQ) for CWD's project when *CONTROLLER-KB* is online
and has provider-disclosable facts for this project; otherwise (VALUES NIL 0).
Strictly enforces :FOR-PROVIDER T so local-only org-wiki claims stay in the llm-wiki skill."
  (if (and *autoinject-kb-context-p* *controller-kb* (fboundp 'session-kb-context-snippet))
      (ignore-errors (funcall 'session-kb-context-snippet cwd :kb *controller-kb* :max-tokens 512))
      (values nil 0)))

(defun ensure-session-kb-context (session cwd)
  "Freeze Turn-0 <kb_context> on SESSION so subsequent turns never mutate the system prompt
and invalidate the provider prompt cache. Returns (VALUES XML-BLOCK-OR-NIL SEQ)."
  (cond
    ((null session)
     (session-kb-context-block cwd))
    ((eq (session-frozen-kb-block session) :none)
     (values nil (session-frozen-kb-seq session)))
    ((stringp (session-frozen-kb-block session))
     (values (session-frozen-kb-block session) (session-frozen-kb-seq session)))
    (t
     (multiple-value-bind (blk seq) (session-kb-context-block cwd)
       (setf (session-frozen-kb-block session) (or blk :none)
             (session-frozen-kb-seq session) (or seq 0))
       (values blk (or seq 0))))))

(defun build-system-prompt (cwd &key extra-system (system-mode "append") (kb-block nil kb-block-supplied-p))
  "Assemble the system prompt from the runtime description, KB global/project knowledge (falling back to
AGENTS.md and APPEND_SYSTEM.md when KB is offline or empty), skills, selective KB context, and client systemPrompt."
  (let* ((home (or (posix:getenv "HOME") ""))
         (proj-scope (and (fboundp 'cwd-project-scope) (funcall 'cwd-project-scope cwd)))
         (kb-ctx (when (and *controller-kb* (fboundp 'session-kb-provider-context))
                   (ignore-errors (funcall 'session-kb-provider-context *controller-kb* cwd))))
         (kb-policy (when (and *controller-kb* kb-ctx (fboundp 'kb-render-always-instructions))
                      (funcall 'kb-render-always-instructions *controller-kb* kb-ctx "global"
                               :kinds '("policy") :max-chars 8000)))
         (kb-global (when (and *controller-kb* kb-ctx (fboundp 'kb-render-always-instructions))
                      (funcall 'kb-render-always-instructions *controller-kb* kb-ctx "global"
                               :kinds '("instruction" "feedback") :max-chars 16000)))
         (kb-project (when (and *controller-kb* kb-ctx proj-scope (fboundp 'kb-render-always-instructions))
                       (funcall 'kb-render-always-instructions *controller-kb* kb-ctx proj-scope
                                :kinds '("instruction" "feedback") :max-chars 16000)))
         (append-sys (or kb-policy (read-optional-text (format nil "~a/.config/cl-ag/APPEND_SYSTEM.md" home))))
         (global-agents (or kb-global (read-optional-text (format nil "~a/.config/cl-ag/AGENTS.md" home))))
         (project-agents (or kb-project (read-optional-text (format nil "~a/AGENTS.md" (string-right-trim "/" cwd)))))
         (skills (load-available-skills cwd))
         (kb-block (if kb-block-supplied-p
                       kb-block
                       (nth-value 0 (session-kb-context-block cwd))))
         (trimmed-extra (string-trim '(#\Space #\Tab #\Newline #\Return) (or extra-system ""))))
    (if (and (string-equal system-mode "replace") (plusp (length trimmed-extra)))
        (format nil "~a~%" trimmed-extra)
        (with-output-to-string (out)
          (format out "~a~%Working directory: ~a~%" *runtime-description* cwd)
          (when (and append-sys (not (section-body-present-p append-sys project-agents)))
            (format out "~%~a~%" append-sys))
          (when global-agents
            (format out "~%<global_instructions~@[ source=\"~a\"~]>~%~a~%</global_instructions>~%"
                    (when kb-global "kb") global-agents))
          (when project-agents
            (if kb-project
                (format out "~%<project_instructions scope=\"~a\" source=\"kb\">~%~a~%</project_instructions>~%"
                        proj-scope project-agents)
                (format out "~%<project_instructions path=\"~a/AGENTS.md\">~%~a~%</project_instructions>~%"
                        (string-right-trim "/" cwd) project-agents)))
          (when skills
            (format out "~%<available_skills>~%")
            (dolist (skill skills)
              (format out "- ~a (~a): ~a~%"
                      (getf skill :name)
                      (getf skill :path)
                      (single-line-preview (getf skill :description) 120)))
            (format out "</available_skills>~%"))
          (when kb-block
            (format out "~%~a~%" kb-block))
          (when (plusp (length trimmed-extra))
            (format out "~%<client_system_prompt>~%~a~%</client_system_prompt>~%" trimmed-extra))))))

(defvar *model-specs-cache* nil
  "Cached (PATH MTIME SPECS) triple for models.json lookups.")

(defun resolve-models-file-path ()
  "Locate the override or the default model catalog."
  (or (let ((override (uiop:getenvp "CL_AG_MODELS_FILE")))
        (and override (uiop:file-exists-p override)))
      (uiop:file-exists-p (uiop:subpathname (user-homedir-pathname) ".config/cl-ag/models.json"))))

(defun model-cost-rates (cost)
  "Return per-million rates when COST has numeric input and output prices."
  (let ((input (json-get cost "input"))
        (output (json-get cost "output"))
        (cached (json-get cost "cacheRead")))
    (when (and (realp input) (realp output))
      (list :input (coerce input 'double-float)
            :output (coerce output 'double-float)
            :cache-read (when (realp cached) (coerce cached 'double-float))))))

(defun provider-models (catalog provider)
  "Return valid model entries for PROVIDER in catalog order."
  (let ((models (json-get catalog "providers" provider "models")))
    (when (vectorp models)
      (loop for model across models
            for id = (json-get model "id")
            for context = (json-get model "contextWindow")
            for limit = (json-get model "maxTokens")
            when (stringp id)
              collect (list :id id :provider provider :name (or (gethash "name" model) id)
                            :reasoning (not (null (gethash "reasoning" model t)))
                            :context-window (if (typep context '(integer 1 *)) context 200000)
                            :max-tokens (if (typep limit '(integer 1 *)) limit 128000)
                            :cost (model-cost-rates (gethash "cost" model)))))))

(defun load-model-specs ()
  "Cache the configured models by catalog path and modification time."
  (let* ((path (resolve-models-file-path))
         (mtime (and path (file-write-date path))))
    (destructuring-bind (&optional previous stamp models) *model-specs-cache*
      (when (and models (equal previous path) (eql stamp mtime))
        (return-from load-model-specs models)))
    (let* ((catalog (when path (json:parse (uiop:read-file-string path))))
           (providers (if *gateway-name* (list *gateway-name*) '("openai" "anthropic")))
           (models (or (loop for provider in providers append (provider-models catalog provider))
                       (if *gateway-name*
                           (list (list :id *default-model* :name *default-model*
                                       :provider *gateway-name* :reasoning t))
                           '((:id "gpt-6.2-sol" :name "GPT-6.2 Sol" :provider "openai"
                              :reasoning t :context-window 1050000 :max-tokens 128000)
                             (:id "claude-opus-5-5" :name "Claude Opus 5.5" :provider "anthropic"
                              :context-window 1000000 :max-tokens 128000))))))
      (setf *model-specs-cache* (list path mtime models))
      models)))

(defun find-model-spec (model-id)
  "Return the cached model spec plist matching MODEL-ID, or NIL."
  (find model-id (load-model-specs)
        :key (lambda (entry) (getf entry :id))
        :test #'string=))

(defun model-provider (model)
  "Return the configured gateway or the provider of a catalogued direct model."
  (or *gateway-name* (getf (find-model-spec model) :provider)
      (error 'cl-ag-error :format-control "Unknown model ~a in models.json."
                          :format-arguments (list model))))

(defun anthropic-model-p (model-id)
  "Return T when MODEL-ID is a Claude model that supports the Anthropic Messages API (/v1/messages)."
  (and (stringp model-id)
       (uiop:string-prefix-p "claude-" (string-downcase model-id))))

(defun make-model-backend (model &key prompt-cache-key reasoning-effort)
  "Create the configured backend for MODEL with its session-specific options.
Routes Claude models (direct or through GPA) to ANTHROPIC-MESSAGES-LLM for native ephemeral prompt caching."
  (let ((provider (model-provider model)))
    (if (or (equal provider "anthropic") (anthropic-model-p model))
        (make-instance 'anthropic-messages-llm :model model
                       :base-url (provider-base-url provider)
                       :key-variable (provider-key-variable provider)
                       :reasoning-effort reasoning-effort)
        (make-instance 'responses-llm :model model
                       :base-url (provider-base-url provider)
                       :key-variable (provider-key-variable provider)
                       :prompt-cache-key prompt-cache-key :reasoning-effort reasoning-effort))))

(defun compute-model-cost-usd (model-id input-tokens output-tokens &optional (cached-tokens 0))
  "Compute USD cost for MODEL-ID from per-million-token rates in models.json.
OpenAI Responses API input_tokens includes cached_tokens, so cached reads are billed once."
  (let* ((spec (find-model-spec model-id))
         (cost (and spec (getf spec :cost))))
    (if cost
        (let* ((in-rate (getf cost :input))
               (out-rate (getf cost :output))
               (cache-rate (or (getf cost :cache-read) in-rate))
               (cached-in (min (max 0 cached-tokens) (max 0 input-tokens)))
               (uncached-in (max 0 (- input-tokens cached-in))))
          (/ (+ (* uncached-in in-rate)
                (* cached-in cache-rate)
                (* (max 0 output-tokens) out-rate))
             1000000.0d0))
        0.0d0)))

(defun load-available-models ()
  "Return an alist of (ID . NAME) models from models.json."
  (mapcar (lambda (spec) (cons (getf spec :id) (getf spec :name)))
          (load-model-specs)))

(defun model-reasoning-p (model-id)
  "Return T when MODEL-ID supports reasoning effort according to models.json."
  (let ((spec (find-model-spec model-id)))
    (if spec (not (null (getf spec :reasoning))) t)))

(defun model-context-window (model-id)
  "Return the configured context window token size for MODEL-ID (default 200000)."
  (let ((spec (find-model-spec model-id)))
    (if spec (or (getf spec :context-window) 200000) 200000)))

(defun apply-autocompact-setting (session arg)
  "Apply \"on\", \"off\", or \"toggle\" ARG to SESSION's autocompact flag and return the new boolean."
  (let ((cmd (string-downcase (string-trim '(#\Space #\Tab) (or arg "")))))
    (cond
      ((string= cmd "on") (setf (session-autocompact-p session) t))
      ((string= cmd "off") (setf (session-autocompact-p session) nil))
      ((string= cmd "toggle")
       (setf (session-autocompact-p session) (not (session-autocompact-p session)))))
    (session-autocompact-p session)))

(defun record-session-llm-usage (session llm resp &key update-last-input-p)
  "Compute cost when absent and accumulate RESP's token and USD usage into SESSION."
  (when (zerop (llm-response-cost-usd resp))
    (setf (llm-response-cost-usd resp)
          (compute-model-cost-usd (llm-model llm)
                                  (llm-response-input-tokens resp)
                                  (llm-response-output-tokens resp)
                                  (llm-response-cached-tokens resp))))
  (when session
    (incf (session-input-tokens session) (llm-response-input-tokens resp))
    (incf (session-output-tokens session) (llm-response-output-tokens resp))
    (incf (session-thought-tokens session) (llm-response-thought-tokens resp))
    (incf (session-cached-tokens session) (llm-response-cached-tokens resp))
    (incf (session-cost-usd session) (llm-response-cost-usd resp))
    (when (and update-last-input-p (plusp (llm-response-input-tokens resp)))
      (setf (session-last-input-tokens session)
            (+ (llm-response-input-tokens resp)
               (llm-response-output-tokens resp))))))

(defun effective-reasoning-effort (model-id effort)
  "Return the API reasoning effort string for MODEL-ID and EFFORT, or NIL when disabled."
  (when (and (model-reasoning-p model-id)
             (valid-reasoning-effort-p effort)
             (not (string-equal effort "off")))
    (string-downcase effort)))

(defun session-backend (session)
  "Build a backend using SESSION's model, cache key and reasoning settings."
  (if session
      (let ((model (session-model session)))
        (make-model-backend model :prompt-cache-key (session-id session)
                                  :reasoning-effort (effective-reasoning-effort
                                                     model (session-reasoning-effort session))))
      (make-model-backend *default-model*)))

(defun estimate-messages-tokens (messages)
  "Estimate token usage of MESSAGES using a 4-characters-per-token heuristic."
  (let ((chars 0))
    (dolist (msg messages)
      (incf chars (length (or (getf msg :content) "")))
      (incf chars (length (or (getf msg :reasoning) "")))
      (dolist (call (getf msg :tool-calls))
        (incf chars (length (tool-call-name call)))
        (incf chars (length (tool-call-arguments-json call)))))
    (ceiling chars 4)))

(defun session-context-used-tokens (session)
  "Return the best available current context token count for SESSION."
  (max (session-last-input-tokens session)
       (estimate-messages-tokens (session-messages session))))

(defun format-session-usage (session)
  "Format a readable usage report for SESSION covering context window and cumulative tokens."
  (let* ((used (session-context-used-tokens session))
         (window (model-context-window (session-model session)))
         (pct (if (plusp window) (* 100.0 (/ (float used) window)) 0.0))
         (in-tok (session-input-tokens session))
         (out-tok (session-output-tokens session))
         (thought-tok (session-thought-tokens session))
         (cached-tok (session-cached-tokens session))
         (cost (session-cost-usd session))
         (total (+ in-tok out-tok)))
    (format nil "Session usage (~a)~%~
Model:    ~a (effort: ~a, mode: ~a)~%~
Messages: ~d~%~
Context:  ~:d / ~:d (~,1f%)~%~
Tokens:   ~:d input (~:d cached) · ~:d output (~:d reasoning) · ~:d total~%~
Cost:     $~,4f"
            (session-id session)
            (session-model session)
            (session-reasoning-effort session)
            *permission-mode*
            (length (session-messages session))
            used window pct
            in-tok cached-tok out-tok thought-tok total
            cost)))

(defun format-aggregate-usage (&optional current-session)
  "Format aggregate token usage across all saved sessions on disk, broken down by model."
  (let ((by-id (make-hash-table :test #'equal))
        (by-model (make-hash-table :test #'equal))
        (total-sessions 0)
        (total-messages 0)
        (total-in 0)
        (total-out 0)
        (total-thought 0)
        (total-cached 0)
        (total-cost 0.0d0))
    (dolist (sess (list-saved-sessions))
      (setf (gethash (session-id sess) by-id) sess))
    (when current-session
      (setf (gethash (session-id current-session) by-id) current-session))
    (maphash (lambda (sid sess)
               (declare (ignore sid))
               (let ((sess-cost (if (plusp (session-cost-usd sess))
                                    (session-cost-usd sess)
                                    (compute-model-cost-usd (session-model sess)
                                                            (session-input-tokens sess)
                                                            (session-output-tokens sess)
                                                            (session-cached-tokens sess)))))
                 (incf total-sessions)
                 (incf total-messages (length (session-messages sess)))
                 (incf total-in (session-input-tokens sess))
                 (incf total-out (session-output-tokens sess))
                 (incf total-thought (session-thought-tokens sess))
                 (incf total-cached (session-cached-tokens sess))
                 (incf total-cost sess-cost)
                 (let* ((m (session-model sess))
                        (entry (or (gethash m by-model) (list 0 0 0 0.0d0))))
                   (incf (first entry))
                   (incf (second entry) (session-input-tokens sess))
                   (incf (third entry) (session-output-tokens sess))
                   (incf (fourth entry) sess-cost)
                   (setf (gethash m by-model) entry))))
             by-id)
    (let ((rows nil))
      (maphash (lambda (m stats) (push (cons m stats) rows)) by-model)
      (setf rows (sort rows #'> :key (lambda (r) (+ (third r) (fourth r)))))
      (with-output-to-string (out)
        (format out "Overall usage across ~:d session~:p (~:d messages)~%"
                total-sessions total-messages)
        (format out "Total: ~:d input (~:d cached) · ~:d output (~:d reasoning) · ~:d total · $~,4f~%"
                total-in total-cached total-out total-thought (+ total-in total-out) total-cost)
        (when rows
          (format out "~%By model:~%")
          (dolist (row rows)
            (destructuring-bind (model count in-tok out-tok mcost) row
              (format out "- ~a (~d session~:p): ~:d in · ~:d out · ~:d total · $~,4f~%"
                      model count in-tok out-tok (+ in-tok out-tok) mcost))))))))

(defun compacted-summary-message-p (message)
  "Return true when MESSAGE is a compacted session summary, stored with role :SUMMARY so that
derived text never counts as a user request."
  (eq (getf message :role) :summary))

(defun compaction-older-reducible-p (messages split)
  "Return true when splitting MESSAGES at SPLIT leaves non-trivial history in OLDER."
  (and split
       (plusp split)
       (< split (length messages))
       (not (and (= split 1)
                 (compacted-summary-message-p (first messages))))))

(defun safe-tool-cycle-boundary-p (messages idx)
  "Return true when IDX sits cleanly after a completed tool-result batch and before an assistant turn."
  (and (> idx 1)
       (< idx (length messages))
       (eq (getf (nth (1- idx) messages) :role) :tool-result)
       (eq (getf (nth idx messages) :role) :assistant)))

(defun split-messages-for-compaction (messages keep-recent)
  "Split MESSAGES into (VALUES OLDER RECENT) at a safe :USER turn or post-tool-result boundary.
Never returns an OLDER slice containing only an existing compacted summary."
  (let ((len (length messages)))
    (if (<= len keep-recent)
        (values nil messages)
        (let* ((target (- len keep-recent))
               (split (or (loop for idx from target downto 1
                                when (and (eq (getf (nth idx messages) :role) :user)
                                          (compaction-older-reducible-p messages idx))
                                  return idx)
                          (loop for idx from target below len
                                when (and (eq (getf (nth idx messages) :role) :user)
                                          (compaction-older-reducible-p messages idx))
                                  return idx)
                          (loop for idx from target downto 2
                                when (and (safe-tool-cycle-boundary-p messages idx)
                                          (compaction-older-reducible-p messages idx))
                                  return idx)
                          (loop for idx from target below len
                                when (and (safe-tool-cycle-boundary-p messages idx)
                                          (compaction-older-reducible-p messages idx))
                                  return idx))))
          (if (compaction-older-reducible-p messages split)
              (values (subseq messages 0 split) (subseq messages split))
              (values nil messages))))))

(defun format-messages-for-compaction (messages)
  "Render older conversation MESSAGES as a bounded transcript for summarization."
  (with-output-to-string (out)
    (dolist (msg messages)
      (let ((role (getf msg :role))
            (content (or (getf msg :content) "")))
        (case role
          (:user
           (format out "USER: ~a~%~%" content))
          (:summary
           (format out "EARLIER SUMMARY: ~a~%~%" content))
          (:assistant
           (when (plusp (length content))
             (format out "ASSISTANT: ~a~%~%" content))
           (dolist (call (getf msg :tool-calls))
             (format out "TOOL CALL ~a: ~a~%"
                     (tool-call-name call) (tool-call-arguments-json call))))
          (:tool-result
           (let ((snippet (if (> (length content) 600)
                              (format nil "~a...[truncated]" (subseq content 0 600))
                              content)))
             (format out "TOOL RESULT (~a): ~a~%~%"
                     (or (getf msg :tool-call-id) "") snippet))))))))

(defvar *autocompact-high-cost-input-rate* 4.0d0
  "Per-million input USD rate at or above which a model uses *AUTOCOMPACT-HIGH-COST-MAX-TOKENS*.")

(defvar *autocompact-high-cost-max-tokens* 260000
  "Maximum context tokens before auto-compacting high-cost frontier models (e.g. claude-fable, gpt-6-astra).")

(defvar *autocompact-default-max-tokens* 400000
  "Maximum context tokens before auto-compacting standard large-window models.")

(defvar *compaction-model* nil
  "Optional explicit model ID for session compaction summaries. When NIL, sessions automatically
fall back to the first available strictly cheaper model in *COMPACTION-FALLBACK-MODELS*.")

(defparameter *compaction-fallback-models*
  '("gemini-4-hydrogen" "claude-sonnet-5-5" "gpt-6.2-sol")
  "Ordered preference list of current-generation, lower-cost, high-window models for session compaction.")

(defun model-input-cost (model-id)
  "Return MODEL-ID's per-million input USD rate from models.json, or NIL when unknown."
  (let* ((spec (find-model-spec model-id))
         (cost (and spec (getf spec :cost)))
         (in-rate (and cost (getf cost :input))))
    (and (realp in-rate) in-rate)))

(defun model-high-cost-p (model-id)
  "Return T when MODEL-ID's input rate in models.json is >= *AUTOCOMPACT-HIGH-COST-INPUT-RATE*."
  (let ((in-rate (model-input-cost model-id)))
    (and in-rate (>= in-rate *autocompact-high-cost-input-rate*))))

(defun autocompact-threshold-for-model (model-id)
  "Return the token threshold at which auto-compaction triggers for MODEL-ID.
Caps high-cost 1M-window models at *AUTOCOMPACT-HIGH-COST-MAX-TOKENS* and standard 1M-window models
at *AUTOCOMPACT-DEFAULT-MAX-TOKENS*, never exceeding 85% of the model's context window."
  (let ((window-cap (floor (* (model-context-window model-id) 0.85)))
        (cost-cap (if (model-high-cost-p model-id)
                      *autocompact-high-cost-max-tokens*
                      *autocompact-default-max-tokens*)))
    (min window-cap cost-cap)))

(defun select-compaction-backend (session &optional fallback-llm)
  "Choose the LLM backend for compacting SESSION.
Uses *COMPACTION-MODEL* if set; otherwise, when FALLBACK-LLM is not a MOCK-LLM, picks the first
available model in *COMPACTION-FALLBACK-MODELS* whose input rate is strictly lower than SESSION's."
  (let* ((model-id (session-model session))
         (session-rate (model-input-cost model-id))
         (override (and (stringp *compaction-model*)
                        (plusp (length *compaction-model*))
                        *compaction-model*))
         (chosen-id
           (or override
               (when (and (not (typep fallback-llm 'mock-llm))
                          session-rate)
                 (find-if (lambda (candidate)
                            (let ((cand-rate (model-input-cost candidate)))
                              (and cand-rate (< cand-rate session-rate))))
                          *compaction-fallback-models*)))))
    (cond
      (chosen-id (make-model-backend chosen-id :reasoning-effort "low"))
      (fallback-llm fallback-llm)
      (t (make-model-backend model-id)))))

(defvar *stale-tool-prune-keep-recent* 8
  "Number of trailing messages always preserved verbatim when batch-pruning stale tool outputs.")

(defvar *stale-tool-prune-min-bytes* 2048
  "Minimum byte length of an older :TOOL-RESULT body eligible for batch pruning.")

(defvar *stale-tool-prune-threshold-bytes* (* 120 1024)
  "Minimum total stale :TOOL-RESULT bytes required to trigger one batch pruning pass.")

(defvar *stale-tool-prune-context-fraction* 0.75d0
  "Fraction of a model's auto-compaction threshold that context must reach before pre-compaction tool pruning runs.")

(defvar *stale-tool-prune-min-reclaim-ratio* 0.5d0
  "Minimum fraction of total message bytes that stale :TOOL-RESULT bodies must represent before pruning invalidates the prompt cache.")

(defun message-payload-length (msg)
  "Return the character length of MSG's content, reasoning, and serialized tool calls."
  (let ((chars (+ (length (or (getf msg :content) ""))
                  (length (or (getf msg :reasoning) "")))))
    (dolist (call (getf msg :tool-calls) chars)
      (incf chars (length (tool-call-name call)))
      (incf chars (length (tool-call-arguments-json call))))))

(defun prune-stale-tool-results (messages &key (keep-recent *stale-tool-prune-keep-recent*)
                                               (min-bytes *stale-tool-prune-min-bytes*)
                                               (threshold-bytes *stale-tool-prune-threshold-bytes*)
                                               (min-reclaim-ratio *stale-tool-prune-min-reclaim-ratio*))
  "Batch-prune oversized stale :TOOL-RESULT bodies older than KEEP-RECENT messages ONLY when
their aggregate size reaches THRESHOLD-BYTES and at least MIN-RECLAIM-RATIO of total message
bytes (so reclaiming them justifies invalidating the prompt cache).
Returns (VALUES NEW-MESSAGES PRUNED-COUNT RECLAIMED-BYTES)."
  (let* ((len (length messages))
         (cutoff (- len keep-recent)))
    (if (<= cutoff 0)
        (values messages 0 0)
        (let ((stale-bytes 0)
              (total-bytes 0))
          (loop for idx from 0
                for msg in messages
                for content = (and (< idx cutoff)
                                   (eq (getf msg :role) :tool-result)
                                   (getf msg :content))
                do (incf total-bytes (message-payload-length msg))
                   (when (and (stringp content)
                              (> (length content) min-bytes)
                              (not (uiop:string-prefix-p "[Pruned " content)))
                     (incf stale-bytes (length content))))
          (if (or (< stale-bytes threshold-bytes)
                  (and (realp min-reclaim-ratio)
                       (plusp min-reclaim-ratio)
                       (or (zerop total-bytes)
                           (< (/ (float stale-bytes 0.0d0) total-bytes)
                              min-reclaim-ratio))))
              (values messages 0 0)
              (let* ((pruned-count 0)
                     (reclaimed 0)
                     (result
                      (loop for idx from 0
                            for msg in messages
                            collect (if (and (< idx cutoff)
                                             (eq (getf msg :role) :tool-result)
                                             (stringp (getf msg :content))
                                             (> (length (getf msg :content)) min-bytes)
                                             (not (uiop:string-prefix-p "[Pruned " (getf msg :content))))
                                        (let* ((old-len (length (getf msg :content)))
                                               (copy (copy-list msg)))
                                          (incf pruned-count)
                                          (incf reclaimed old-len)
                                          (setf (getf copy :content)
                                                (format nil "[Pruned ~:d bytes of earlier tool output]" old-len))
                                          copy)
                                        msg))))
                (values result pruned-count reclaimed)))))))

(defun maybe-prune-stale-tool-results (session messages model-id)
  "Run pre-compaction stale tool pruning on SESSION when auto-compaction is enabled and
context usage has reached *STALE-TOOL-PRUNE-CONTEXT-FRACTION* of MODEL-ID's compaction threshold.
Returns (VALUES NEW-MESSAGES PRUNED-COUNT RECLAIMED-BYTES)."
  (if (and session (session-autocompact-p session))
      (let* ((threshold (autocompact-threshold-for-model model-id))
             (gate (floor (* threshold *stale-tool-prune-context-fraction*)))
             (used (session-context-used-tokens session)))
        (if (< used gate)
            (values messages 0 0)
            (multiple-value-bind (pruned-msgs pruned-count reclaimed)
                (prune-stale-tool-results messages)
              (when (plusp pruned-count)
                (setf (session-messages session) pruned-msgs
                      (session-image-context session) nil)
                (when (plusp (session-last-input-tokens session))
                  (setf (session-last-input-tokens session)
                        (max 0 (- (session-last-input-tokens session)
                                  (floor reclaimed 4))))))
              (values pruned-msgs pruned-count reclaimed))))
      (values messages 0 0)))

(defun compact-session (session &key llm instructions (keep-recent 4))
  "Summarize older messages in SESSION using LLM while keeping recent turns intact.
Returns (VALUES COMPACTED-P SUMMARY-OR-REASON)."
  (multiple-value-bind (older recent)
      (split-messages-for-compaction (session-messages session) keep-recent)
    (if (null older)
        (values nil "Session has too few turns to compact.")
        (let* ((active-llm (or llm *llm-backend*
                               (select-compaction-backend session)))
               (transcript (format-messages-for-compaction older))
               (prompt (format nil "Summarize this earlier coding session history concisely so work can continue seamlessly. Preserve goals, key decisions, modified file paths, exact symbol names, test results, and open next steps.~@[~%Additional instructions: ~a~]~%~%<history>~%~a~%</history>"
                               (when (and (stringp instructions) (plusp (length instructions)))
                                 instructions)
                               transcript))
               (resp (llm-complete active-llm (list (list :role :user :content prompt))
                                   :system "You produce dense, factual engineering session summaries."))
               (summary (string-trim '(#\Space #\Tab #\Newline) (llm-response-text resp))))
          (setf (session-messages session)
                (cons (list :role :summary
                            :content (format nil "[Compacted session summary]~%~a" summary))
                      recent)
                (session-image-context session) nil
                ;; Allow the freshly compacted prefix to capture the latest frozen KB snapshot once
                (session-frozen-kb-block session) nil)
          (setf (session-last-input-tokens session)
                (estimate-messages-tokens (session-messages session)))
          (record-session-llm-usage session active-llm resp)
          (ignore-errors (session-save session))
          (values t summary)))))

(defun malformed-context-reason (context)
  "Return why CONTEXT, read from the image, is not a list of message plists shaped as the
controller stores them, or NIL when it is."
  (flet ((plist-p (x)
           "True when X is a proper list of even length."
           (and (listp x)
                (let ((n (ignore-errors (list-length x))))
                  (and n (evenp n))))))
    (if (not (and (listp context) (ignore-errors (list-length context))))
        "the context is not a proper list"
        (loop for message in context
              for n from 1
              for role = (and (plist-p message) (getf message :role))
              for calls = (and (eq role :assistant) (getf message :tool-calls))
              do (cond
                   ((not (plist-p message))
                    (return (format nil "message ~d is not a plist" n)))
                   ((not (member role '(:user :assistant :tool-result :summary)))
                    (return (format nil "message ~d has role ~s" n role)))
                   ((not (stringp (getf message :content)))
                    (return (format nil "message ~d has no string :content" n)))
                   ((and (eq role :tool-result) (not (stringp (getf message :tool-call-id))))
                    (return (format nil "message ~d has no string :tool-call-id" n)))
                   ((not (and (listp calls) (ignore-errors (list-length calls))
                              (every (lambda (call)
                                       (and (plist-p call)
                                            (stringp (getf call :id))
                                            (stringp (getf call :name))
                                            (typep (getf call :arguments-json) '(or null string))))
                                     calls)))
                    (return (format nil "message ~d has malformed :tool-calls" n))))))))

(defun append-line-to-newest (messages line)
  "Return MESSAGES with LINE appended on its own line to the newest message's content."
  (let ((newest (copy-list (car (last messages)))))
    (setf (getf newest :content) (format nil "~a~%~a" (or (getf newest :content) "") line))
    (append (butlast messages) (list newest))))

(defun push-image-context (session messages)
  "Store MESSAGES, serialized, as SESSION's context in the image and remember what was stored.
If the worker exits unexpectedly, clear cached image context and let the turn continue cleanly."
  (let ((serialized (mapcar #'serialize-message-for-disk messages)))
    (handler-case
        (progn
          (worker-set-context (ensure-worker-client (session-cwd session)) (session-id session) serialized)
          (setf (session-image-context session) serialized))
      (agent-aborted (c) (error c))
      (cl-ag-error (c)
        (setf (session-image-context session) nil)
        (ignore-errors
          (format *error-output* "~&[cl-ag] Ignoring worker error during context push: ~a~%" c)
          (finish-output *error-output*))
        nil))))

(defun sync-image-context (session messages)
  "Before a model call, read SESSION's context from the image and return the messages to send.
When it differs from what was last stored, a well-formed edit is adopted, followed by the
MESSAGES added since, and a malformed one is reverted with an error appended to the newest
message; the result is stored back. With nothing stored yet, no context in the image, or if
the worker exited unexpectedly, MESSAGES are returned unchanged so the turn continues cleanly."
  (let ((pushed (session-image-context session)))
    (if (null pushed)
        messages
        (handler-case
            (multiple-value-bind (context present error)
                (worker-get-context (ensure-worker-client (session-cwd session)) (session-id session))
              (if (or (not present) (and (null error) (equal context pushed)))
                  messages
                  (let* ((reason (or error (malformed-context-reason context)))
                         (next (if reason
                                   (append-line-to-newest
                                    messages (format nil "[Context edit reverted: ~a]" reason))
                                   (append (mapcar #'deserialize-message-from-disk context)
                                           (nthcdr (length pushed) messages)))))
                    (push-image-context session next)
                    next)))
          (agent-aborted (c) (error c))
          (cl-ag-error (c)
            (setf (session-image-context session) nil)
            (ignore-errors
              (format *error-output* "~&[cl-ag] Ignoring worker error during context sync: ~a~%" c)
              (finish-output *error-output*))
            messages)))))

(defun usage-meter-line (session turn start)
  "Return the usage line for TURN of the prompt that began at internal real time START: context
size against the window, the session's cumulative tokens and cost, and elapsed minutes."
  (format nil "[turn ~d | context ~:d/~:d | tokens ~:d | $~,4f | ~,1f min]"
          turn
          (session-context-used-tokens session)
          (model-context-window (session-model session))
          (+ (session-input-tokens session) (session-output-tokens session))
          (session-cost-usd session)
          (/ (- (get-internal-real-time) start) internal-time-units-per-second 60.0)))

(defun apply-llm-enter-effects (messages effects)
  "Apply :ADD-MESSAGES and :ABORT effects returned by :LLM-QUERY :ENTER hooks."
  (let ((next messages))
    (dolist (eff effects next)
      (case (hook-effect-kind eff)
        (:abort
         (error 'agent-aborted :format-control "~a"
                               :format-arguments (list (hook-effect-payload eff))))
        (:add-messages
         (setf next (append next (hook-effect-payload eff))))))))

(defun complete-interrupted-tool-results (messages)
  "Fill unanswered calls before the next turn without executing tools or replacing results."
  (let ((pending nil)
        (completed nil))
    (flet ((finish-pending ()
             "Record unknown outcomes for calls interrupted before their results were saved."
             (dolist (call pending)
               (push (list :role :tool-result
                           :tool-call-id (tool-call-id call)
                           :ok nil
                           :content "Tool execution interrupted before a result was recorded; outcome unknown. Check state before retrying.")
                     completed))
             (setf pending nil)))
      (dolist (message messages)
        (if (eq (getf message :role) :tool-result)
            (setf pending (remove (getf message :tool-call-id) pending
                                  :key #'tool-call-id :test #'equal))
            (finish-pending))
        (push message completed)
        (when (eq (getf message :role) :assistant)
          (setf pending (getf message :tool-calls))))
      (finish-pending))
    (nreverse completed)))

(defvar *isolate-session-from-image* nil
  "When true, INVOKE does not push or sync conversation context with the shared worker image.")

(defun invoke (task &key session images cwd llm tools hooks
                         return-type return-parser
                         on-text-delta on-thought-delta
                         on-tool-start on-tool-end
                         on-usage-update drain-steering-fn)
  "Run the Jaz-inspired Common Lisp agent loop for TASK and return the final result value.
Propagates dynamic scopes, hooks, and recursion depth across nested invocations."
  (let* ((active-cwd (or cwd (and session (session-cwd session)) *session-cwd* (fs:cwd)))
         (model-id (if session (session-model session) *default-model*))
         (active-llm (or llm *llm-backend* (session-backend session)))
         (active-tools (or tools (default-tools)))
         (extra-hooks (append hooks
                              (when return-type
                                (list (make-instance 'return-type-hook
                                                     :type-spec return-type
                                                     :parser return-parser)))))
         (*invoke-depth* (1+ *invoke-depth*))
         (*session-cwd* active-cwd)
         (*session-id* (if session (session-id session) *session-id*))
         (start (get-internal-real-time))
         (*active-hooks* (append extra-hooks *active-hooks*)))
    (dispatch-hooks :invoke :enter (list :task task :cwd active-cwd))
    (let ((supplied (find :supply-result
                          (dispatch-hooks :invoke :send (list :task task :cwd active-cwd))
                          :key #'hook-effect-kind)))
      (when supplied
        (let ((val (hook-effect-payload supplied)))
          (dispatch-hooks :invoke :exit (list :task task :status :completed :result val))
          (return-from invoke val))))
    (multiple-value-bind (frozen-kb-block frozen-kb-seq)
        (ensure-session-kb-context session active-cwd)
      (let ((delta-hook nil))
        (when (and *autoinject-kb-context-p* *controller-kb* (not *isolate-session-from-image*))
          (when (find-class 'kb-context-delta-hook nil)
            (setf delta-hook (make-instance 'kb-context-delta-hook
                                            :kb *controller-kb*
                                            :cwd active-cwd
                                            :last-seq frozen-kb-seq))
            (push delta-hook *active-hooks*)))
        (let* ((system (build-system-prompt active-cwd
                                            :extra-system (and session (session-system-prompt session))
                                            :system-mode (or (and session (session-system-prompt-mode session))
                                                             "append")
                                            :kb-block frozen-kb-block))
               (schemas (tool-schemas active-tools))
               (user-msg (list :role :user :content task :images images))
               (messages (if session
                             (append (complete-interrupted-tool-results (session-messages session))
                                     (list user-msg))
                             (list user-msg)))
               (final-result ""))
          (unwind-protect
               (loop for iteration from 0
                     do (when (cancelled-p)
                          (error 'agent-aborted :format-control "Turn cancelled."))
                        (when (and session (not *isolate-session-from-image*))
                          (setf messages (sync-image-context session messages)))
                        (when session
                          (setf (session-messages session) messages)
                          (multiple-value-bind (pruned-msgs pruned-count)
                              (maybe-prune-stale-tool-results session messages model-id)
                            (when (plusp pruned-count)
                              (setf messages pruned-msgs))))
                        (when (and session (session-autocompact-p session))
                          (let ((threshold (autocompact-threshold-for-model model-id)))
                            (setf (session-messages session) messages)
                            (when (>= (session-context-used-tokens session) threshold)
                              (let ((comp-res (when (and *active-attempt-budget*
                                                         (fboundp 'enforce-budget-before-dispatch))
                                                (funcall 'enforce-budget-before-dispatch
                                                         *active-attempt-budget*
                                                         :kind :compaction
                                                         :input-tokens (session-context-used-tokens session))))
                                    (comp-llm (select-compaction-backend session active-llm)))
                                (multiple-value-bind (compacted)
                                    (ignore-errors (compact-session session :llm comp-llm))
                                  (when (and comp-res (fboundp 'reconcile-budget))
                                    (funcall 'reconcile-budget *active-attempt-budget* comp-res
                                             :outcome (if compacted :ok :unknown)))
                                  (when compacted
                                    (setf messages (session-messages session))
                                    (when on-usage-update (funcall on-usage-update session))))))))
                    (let* ((enter-effects (dispatch-hooks :llm-query :enter
                                                          (list :messages messages :model (llm-model active-llm))
                                                          :iteration iteration))
                           (query-messages (apply-llm-enter-effects messages enter-effects))
                           (send-effects (dispatch-hooks :llm-query :send
                                                         (list :messages query-messages)
                                                         :iteration iteration))
                           (supplied-resp (find :supply-result send-effects :key #'hook-effect-kind))
                           (llm-reservation (when (and (null supplied-resp)
                                                       *active-attempt-budget*
                                                       (fboundp 'enforce-budget-before-dispatch))
                                              (funcall 'enforce-budget-before-dispatch
                                                       *active-attempt-budget*
                                                       :kind :llm
                                                       :input-tokens (estimate-messages-tokens query-messages))))
                           (resp (if supplied-resp
                                     (hook-effect-payload supplied-resp)
                                     (let ((completed-p nil))
                                       (unwind-protect
                                            (prog1
                                                (llm-complete active-llm query-messages
                                                              :system system
                                                              :tools schemas
                                                              :on-text-delta on-text-delta
                                                              :on-thought-delta on-thought-delta)
                                              (setf completed-p t))
                                         (when (and (not completed-p) llm-reservation (fboundp 'reconcile-budget))
                                           (funcall 'reconcile-budget *active-attempt-budget* llm-reservation
                                                    :outcome :unknown)))))))
                      (when (and llm-reservation (fboundp 'reconcile-budget))
                        (funcall 'reconcile-budget *active-attempt-budget* llm-reservation
                                 :outcome :ok
                                 :input-tokens (llm-response-input-tokens resp)
                                 :output-tokens (llm-response-output-tokens resp)
                                 :cached-tokens (llm-response-cached-tokens resp)
                                 :actual-usd (when (plusp (llm-response-cost-usd resp))
                                               (llm-response-cost-usd resp))))
                      (when (cancelled-p)
                        (error 'agent-aborted :format-control "Turn cancelled."))
                      (dolist (eff (dispatch-hooks :llm-query :complete
                                                   (list :response resp)
                                                   :iteration iteration))
                        (when (eq (hook-effect-kind eff) :modify-result)
                          (setf resp (hook-effect-payload eff))))
                      (record-session-llm-usage session active-llm resp :update-last-input-p t)
                      (dispatch-hooks :llm-query :exit (list :response resp) :iteration iteration)
                      (when (and session on-usage-update)
                        (funcall on-usage-update session))
                      (let ((calls (llm-response-tool-calls resp))
                            (text (llm-response-text resp))
                            (reasoning (llm-response-reasoning resp)))
                        (setf messages
                              (append messages
                                      (list (list :role :assistant
                                                  :content text
                                                  :reasoning reasoning
                                                  :tool-calls calls))))
                        (when (and session (not *isolate-session-from-image*))
                          (push-image-context session messages))
                        (if (null calls)
                            (let ((steered (when drain-steering-fn (funcall drain-steering-fn t))))
                              (if steered
                                  (setf messages (append messages steered))
                                  (progn
                                    (setf final-result text)
                                    (dolist (eff (dispatch-hooks :invoke :complete
                                                                 (list :result final-result)
                                                                 :iteration iteration))
                                      (when (eq (hook-effect-kind eff) :modify-result)
                                        (setf final-result (hook-effect-payload eff))))
                                    (when session
                                      (setf (session-messages session) messages))
                                    (dispatch-hooks :invoke :exit
                                                    (list :status :completed :result final-result)
                                                    :iteration iteration)
                                    (return final-result))))
                            (progn
                              (dolist (call calls)
                                (when (cancelled-p)
                                  (error 'agent-aborted :format-control "Turn cancelled."))
                                (when (and *active-attempt-budget*
                                           (fboundp 'budget-tool-timeout))
                                  (funcall 'budget-tool-timeout *active-attempt-budget*))
                                (let* ((cname (tool-call-name call))
                                       (cid (tool-call-id call))
                                       (cargs (tool-call-arguments call))
                                       (spec (find-tool-spec cname active-tools)))
                                  (when on-tool-start
                                    (funcall on-tool-start cid cname
                                             (if spec (tool-spec-kind spec) "other")
                                             cargs))
                                  (let ((res (execute-tool cname cargs active-tools :iteration iteration)))
                                    (setf messages
                                          (append messages
                                                  (list (list :role :tool-result
                                                              :tool-call-id cid
                                                              :ok (not (null (getf res :ok)))
                                                              :content (or (getf res :text) "")
                                                              :images (getf res :images)))))
                                    (when on-tool-end
                                      (funcall on-tool-end cid cname res)))))
                              (when session
                                (setf messages (append-line-to-newest
                                                messages
                                                (usage-meter-line session (1+ iteration) start))))
                              (let ((steered (when drain-steering-fn (funcall drain-steering-fn))))
                                (when steered
                                  (setf messages (append messages steered)))))))))
        (when session
          (when (and delta-hook (slot-exists-p delta-hook 'last-seq))
            (setf (session-frozen-kb-seq session)
                  (max (session-frozen-kb-seq session) (slot-value delta-hook 'last-seq))))
          (setf (session-messages session)
                (complete-interrupted-tool-results messages)))))))))
