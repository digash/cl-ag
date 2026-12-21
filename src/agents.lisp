;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket F: Independent agent jobs, scoped read-only/writer isolation & handles
;;; ============================================================================

(defparameter *read-only-tool-names* '("read" "ls" "find" "grep")
  "Strict allowlist of tools permitted for read-only investigator jobs.")

(defparameter *writer-tool-names* '("read" "write" "edit" "ls" "find" "grep")
  "Tools permitted for isolated worktree writer jobs (no shared worker Lisp or MCP by default).")

(defun make-local-file-tool-specs (allowed-names)
  "Construct pure local-filesystem TOOL-SPEC instances for ALLOWED-NAMES without touching the shared worker image.
Signals CL-AG-ERROR on empty/NIL scope (since NIL would otherwise select DEFAULT-TOOLS) or unknown tool names."
  (unless (and (listp allowed-names) (plusp (length allowed-names)))
    (error 'cl-ag-error :format-control "Tool scope must be a non-empty list of allowed tool names; NIL is forbidden."))
  (let* ((all-local
           (list
            (make-tool-spec
             :name "read" :kind "read"
             :description "Read text file (1-based offset) inside job working directory."
             :parameters (schema-object
                          (list "path" (schema-prop "string" "File path.")
                                "offset" (schema-prop "integer" "1-based start line." "minimum" 1)
                                "limit" (schema-prop "integer" "Max lines." "minimum" 1 "maximum" 10000))
                          '("path"))
             :handler (lambda (args)
                        (let* ((path (resolve-tool-path (gethash "path" args)))
                               (offset (or (gethash "offset" args) 1))
                               (limit (or (gethash "limit" args) 2000)))
                          (list :ok t :text (fs:read-file path :offset offset :limit limit)))))
            (make-tool-spec
             :name "write" :kind "edit"
             :description "Write UTF-8 file inside isolated job worktree."
             :parameters (schema-object
                          (list "path" (schema-prop "string" "File path.")
                                "content" (schema-prop "string" "UTF-8 content."))
                          '("path" "content"))
             :handler (lambda (args)
                        (let ((path (resolve-tool-path (gethash "path" args)))
                              (content (gethash "content" args)))
                          (fs:write-file path content)
                          (list :ok t :text (format nil "Wrote ~a (~d chars)." path (length content))))))
            (make-tool-spec
             :name "edit" :kind "edit"
             :description "Apply exact unique disjoint replacements inside isolated job worktree."
             :parameters (schema-object
                          (list "path" (schema-prop "string" "File path.")
                                "edits" (json-object
                                         "type" "array" "minItems" 1
                                         "items" (schema-object
                                                  (list "oldText" (schema-prop "string" "Exact substring." "minLength" 1)
                                                        "newText" (schema-prop "string" "Replacement."))
                                                  '("oldText" "newText"))))
                          '("path" "edits"))
             :handler (lambda (args)
                        (let* ((path (resolve-tool-path (gethash "path" args)))
                               (edits (loop for e across (gethash "edits" args)
                                            collect (cons (gethash "oldText" e) (gethash "newText" e)))))
                          (list :ok t :text (fs:edit-file* path edits)))))
            (make-tool-spec
             :name "ls" :kind "read"
             :description "List directory entries inside job working directory."
             :parameters (schema-object
                          (list "path" (schema-prop "string" "Directory (default cwd).")
                                "hidden" (schema-prop "boolean" "Include dotfiles.")
                                "limit" (schema-prop "integer" "Max entries." "minimum" 1 "maximum" 10000)))
             :handler (lambda (args)
                        (let ((path (resolve-tool-path (gethash "path" args))))
                          (list :ok t :text (format nil "~{~a~^~%~}"
                                                    (fs:ls path :hidden (not (null (gethash "hidden" args)))
                                                                :limit (or (gethash "limit" args) 500)))))))
            (make-tool-spec
             :name "find" :kind "search"
             :description "Find paths matching basename glob inside job working directory."
             :parameters (schema-object
                          (list "pattern" (schema-prop "string" "Basename glob.")
                                "path" (schema-prop "string" "Root dir (default cwd).")
                                "hidden" (schema-prop "boolean" "Include hidden.")
                                "maxDepth" (schema-prop "integer" "Max depth." "minimum" 0)
                                "limit" (schema-prop "integer" "Max rows." "minimum" 1 "maximum" 10000))
                          '("pattern"))
             :handler (lambda (args)
                        (let ((path (resolve-tool-path (gethash "path" args))))
                          (list :ok t :text (format nil "~{~a~^~%~}"
                                                    (fs:find-files (gethash "pattern" args)
                                                                   :path path
                                                                   :hidden (not (null (gethash "hidden" args)))
                                                                   :max-depth (gethash "maxDepth" args)
                                                                   :limit (or (gethash "limit" args) 500)))))))
            (make-tool-spec
             :name "grep" :kind "search"
             :description "Search text files by regex or literal=true inside job working directory."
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
                        (let ((path (resolve-tool-path (gethash "path" args))))
                          (list :ok t :text (fs:grep (gethash "pattern" args)
                                                     :path path
                                                     :glob (gethash "glob" args)
                                                     :literal (not (null (gethash "literal" args)))
                                                     :ignore-case (not (null (gethash "ignoreCase" args)))
                                                     :context (or (gethash "context" args) 0)
                                                     :limit (or (gethash "limit" args) 500)
                                                     :hidden (not (null (gethash "hidden" args))))))))))
         (selected nil))
    (dolist (name allowed-names)
      (let ((spec (find name all-local :key #'tool-spec-name :test #'string=)))
        (unless spec
          (error 'cl-ag-error :format-control "Tool ~s is not permitted in isolated agent job scope."
                              :format-arguments (list name)))
        (push spec selected)))
    (nreverse selected)))

(defclass tool-allowlist-hook (hook)
  ((allowed-names :initarg :allowed-names :reader hook-allowed-names))
  (:documentation "Execution-level enforcement hook vetoing any tool outside ALLOWED-NAMES."))

(defmethod on-event ((hook tool-allowlist-hook) event)
  (when (and (eq (hook-event-span event) :tool-call)
             (eq (hook-event-stage event) :enter))
    (let ((name (getf (hook-event-data event) :name)))
      (unless (member name (hook-allowed-names hook) :test #'string=)
        (list (make-hook-effect
               :kind :veto
               :payload (format nil "Tool ~s is forbidden by job scope (allowed: ~{~a~^, ~})."
                                name (hook-allowed-names hook))))))))

;;; ----------------------------------------------------------------------------
;;; Isolated Git worktree management for writer jobs
;;; ----------------------------------------------------------------------------

(defun create-isolated-worktree (repo-dir worktree-dir &optional (base-ref "HEAD"))
  "Create a detached Git worktree of REPO-DIR at WORKTREE-DIR for an isolated writer job.
Never modifies the main checkout, never auto-merges or resets."
  (ensure-directories-exist (format nil "~a/.keep" (string-right-trim "/" (namestring worktree-dir))))
  (ignore-errors (delete-file (format nil "~a/.keep" (string-right-trim "/" (namestring worktree-dir)))))
  (multiple-value-bind (out err code)
      (uiop:run-program (list "git" "-C" (namestring repo-dir)
                              "worktree" "add" "--detach"
                              (namestring worktree-dir) base-ref)
                        :output :string :error-output :string :ignore-error-status t)
    (unless (zerop code)
      (error 'cl-ag-error :format-control "Failed to create isolated worktree at ~a: ~a ~a"
                          :format-arguments (list worktree-dir out err)))
    (fs:realpath-resolve (namestring worktree-dir))))

(defun remove-isolated-worktree (repo-dir worktree-dir)
  "Cleanly remove an isolated Git worktree created for a writer job."
  (when (and repo-dir worktree-dir (probe-file worktree-dir))
    (ignore-errors
      (uiop:run-program (list "git" "-C" (namestring repo-dir)
                              "worktree" "remove" "--force" (namestring worktree-dir))
                        :output :string :error-output :string :ignore-error-status t))))

;;; ----------------------------------------------------------------------------
;;; Job handles & job manager
;;; ----------------------------------------------------------------------------

(defstruct (agent-job (:conc-name job-))
  "Handle and persisted record for one independent bounded agent investigation or writer job."
  (id "" :type string)
  (parent-id nil)
  (work-id "" :type string)
  (attempt-id "" :type string)
  (attempt-version 1 :type integer)
  (run-id "run-default" :type string)
  (role "investigator" :type string)
  (mode :read-only :type keyword) ; :read-only | :writer
  (objective "" :type string)
  (inputs nil :type list)
  (facts nil :type list)
  (checks nil :type list)
  (allowed-tools nil :type list)
  (cwd "" :type string)
  (repo-dir nil)
  (worktree-dir nil)
  (state-dir nil)
  (session-id "" :type string)
  (status :pending :type keyword) ; :pending | :running | :completed | :failed | :cancelled | :exhausted | :needs-reconciliation
  (hypothesis-truth "open" :type string)
  (result "" :type string)
  (error-message nil)
  (usage nil :type list)
  (cancel-flag (list nil))
  (thread nil)
  (created-at (iso-timestamp) :type string)
  (updated-at (iso-timestamp) :type string))

(defstruct (job-manager (:conc-name jm-))
  "Controller-owned registry of independent agent jobs surviving client disconnects and restarts."
  (state-dir "" :type string)
  (lock (bt:make-lock "cl-ag-job-manager"))
  (jobs (make-hash-table :test #'equal))
  (kb nil)
  (kb-context nil)
  (operator-role-map nil)
  (model-catalog nil)
  (run-budgets (make-hash-table :test #'equal))
  (seq 0 :type integer))

(defun job-record-path (manager job-id)
  (format nil "~a/jobs/~a.sexp" (string-right-trim "/" (jm-state-dir manager)) job-id))

(defun persist-job-unlocked (manager job)
  "Atomically write JOB's durable identity and status to disk."
  (let* ((fs::*bypass-guards* t)
         (path (job-record-path manager (job-id job)))
         (tmp (format nil "~a.tmp.~d" path (posix:getpid))))
    (setf (job-updated-at job) (iso-timestamp))
    (ensure-directories-exist tmp)
    (with-open-file (out tmp :direction :output :if-exists :supersede :external-format :utf-8)
      (with-standard-io-syntax
        (prin1 (list :id (job-id job)
                     :parent-id (job-parent-id job)
                     :work-id (job-work-id job)
                     :attempt-id (job-attempt-id job)
                     :attempt-version (job-attempt-version job)
                     :run-id (job-run-id job)
                     :role (job-role job)
                     :mode (job-mode job)
                     :objective (job-objective job)
                     :inputs (job-inputs job)
                     :checks (job-checks job)
                     :allowed-tools (job-allowed-tools job)
                     :cwd (job-cwd job)
                     :repo-dir (job-repo-dir job)
                     :worktree-dir (job-worktree-dir job)
                     :state-dir (job-state-dir job)
                     :session-id (job-session-id job)
                     :status (job-status job)
                     :hypothesis-truth (job-hypothesis-truth job)
                     :result (job-result job)
                     :error-message (job-error-message job)
                     :usage (job-usage job)
                     :created-at (job-created-at job)
                     :updated-at (job-updated-at job))
               out)
        (terpri out)))
    (posix:rename tmp path)
    path))

(defun open-job-manager (state-dir &key kb kb-context operator-role-map model-catalog)
  "Open or restore a JOB-MANAGER rooted at STATE-DIR.
Any job that was :RUNNING or :PENDING before a process restart is marked :NEEDS-RECONCILIATION
so unknown side effects are NEVER blindly redispatched."
  (let* ((dir (string-right-trim "/" (namestring state-dir)))
         (mgr (make-job-manager :state-dir dir
                                :kb kb
                                :kb-context (or kb-context (make-client-context :actor "controller"))
                                :operator-role-map operator-role-map
                                :model-catalog model-catalog))
         (pattern (merge-pathnames "jobs/*.sexp" (uiop:ensure-directory-pathname dir))))
    (ensure-directories-exist (format nil "~a/jobs/.keep" dir))
    (dolist (path (ignore-errors (directory pattern)))
      (let ((data (ignore-errors
                    (with-open-file (in path :direction :input :external-format :utf-8)
                      (let ((*read-eval* nil)) (read in))))))
        (when (and (listp data) (stringp (getf data :id)))
          (let* ((saved-status (getf data :status))
                 (restored-status (if (member saved-status '(:running :pending))
                                      :needs-reconciliation
                                      saved-status))
                 (job (make-agent-job
                       :id (getf data :id)
                       :parent-id (getf data :parent-id)
                       :work-id (or (getf data :work-id) "")
                       :attempt-id (or (getf data :attempt-id) "")
                       :attempt-version (or (getf data :attempt-version) 1)
                       :run-id (or (getf data :run-id) "run-default")
                       :role (or (getf data :role) "investigator")
                       :mode (or (getf data :mode) :read-only)
                       :objective (or (getf data :objective) "")
                       :inputs (getf data :inputs)
                       :checks (getf data :checks)
                       :allowed-tools (getf data :allowed-tools)
                       :cwd (or (getf data :cwd) "")
                       :repo-dir (getf data :repo-dir)
                       :worktree-dir (getf data :worktree-dir)
                       :state-dir (getf data :state-dir)
                       :session-id (or (getf data :session-id) "")
                       :status restored-status
                       :hypothesis-truth (or (getf data :hypothesis-truth) "open")
                       :result (or (getf data :result) "")
                       :error-message (if (eq restored-status :needs-reconciliation)
                                          "Process restarted while job was active; reconcile side effects before retry."
                                          (getf data :error-message))
                       :usage (getf data :usage)
                       :created-at (or (getf data :created-at) (iso-timestamp))
                       :updated-at (or (getf data :updated-at) (iso-timestamp)))))
            (setf (gethash (job-id job) (jm-jobs mgr)) job)
            (when (eq restored-status :needs-reconciliation)
              (persist-job-unlocked mgr job))))))
    mgr))

(defun build-job-prompt (objective inputs facts checks)
  "Construct a focused, bounded task prompt containing only objective, immutable inputs, relevant facts, and checks."
  (with-output-to-string (out)
    (format out "Objective: ~a~%" objective)
    (when inputs
      (format out "~%Immutable inputs:~%~{- ~a~%~}" inputs))
    (when facts
      (format out "~%Relevant facts:~%~{- ~a~%~}" facts))
    (when checks
      (format out "~%Required checks:~%~{- ~a~%~}" checks))))

(defun job-summary-plist (job)
  "Return a clean, serializable status & output plist for JOB including attempt and immutable input IDs."
  (list :job-id (job-id job)
        :parent-id (job-parent-id job)
        :work-id (job-work-id job)
        :attempt-id (job-attempt-id job)
        :attempt-version (job-attempt-version job)
        :run-id (job-run-id job)
        :role (job-role job)
        :mode (job-mode job)
        :cwd (job-cwd job)
        :inputs (job-inputs job)
        :checks (job-checks job)
        :status (job-status job)
        :hypothesis-truth (job-hypothesis-truth job)
        :result (job-result job)
        :error (job-error-message job)
        :usage (job-usage job)
        :created-at (job-created-at job)
        :updated-at (job-updated-at job)))

(defun get-job-status (manager job-id)
  "Inspect status of JOB-ID in MANAGER (usable from any client even after the launcher disconnected)."
  (bt:with-lock-held ((jm-lock manager))
    (let ((job (gethash job-id (jm-jobs manager))))
      (when job (job-summary-plist job)))))

(defun list-jobs (manager)
  "Return summary plists for all jobs known to MANAGER."
  (bt:with-lock-held ((jm-lock manager))
    (let ((out nil))
      (maphash (lambda (id job) (declare (ignore id)) (push (job-summary-plist job) out))
               (jm-jobs manager))
      (sort out #'string< :key (lambda (j) (getf j :job-id))))))

(defun cancel-job (manager job-id)
  "Cancel JOB-ID cleanly without affecting any sibling job. Returns T when found."
  (bt:with-lock-held ((jm-lock manager))
    (let ((job (gethash job-id (jm-jobs manager))))
      (when job
        (setf (car (job-cancel-flag job)) t)
        t))))

(defun reconcile-job (manager job-id &key (status :failed) (hypothesis-truth "open") (note "reconciled"))
  "Explicitly reconcile a :NEEDS-RECONCILIATION job after inspecting external side effects."
  (bt:with-lock-held ((jm-lock manager))
    (let ((job (gethash job-id (jm-jobs manager))))
      (unless job
        (error 'cl-ag-error :format-control "Unknown job ~a." :format-arguments (list job-id)))
      (unless (eq (job-status job) :needs-reconciliation)
        (error 'cl-ag-error :format-control "Job ~a is in state ~s, not :NEEDS-RECONCILIATION."
                            :format-arguments (list job-id (job-status job))))
      (setf (job-status job) status
            (job-hypothesis-truth job) hypothesis-truth
            (job-error-message job) note)
      (persist-job-unlocked manager job)
      ;; Report reconciled outcome to KB if attached (works for in-process service or socket path)
      (when (jm-kb manager)
        (kb:client-request (jm-kb manager)
                           (list :v 1 :op :report
                                 :request (format nil "reconcile-~a-~d" job-id (get-universal-time))
                                 :data (list :attempt (job-attempt-id job)
                                             :expected-version (job-attempt-version job)
                                             :status status
                                             :hypothesis-truth hypothesis-truth
                                             :summary note))
                           (jm-kb-context manager)))
      (job-summary-plist job))))

(defun wait-for-job (manager job-id &key (timeout 30))
  "Wait up to TIMEOUT seconds for JOB-ID's worker thread to finish and return its summary plist."
  (let ((job (bt:with-lock-held ((jm-lock manager)) (gethash job-id (jm-jobs manager)))))
    (when (and job (job-thread job))
      (let ((deadline (+ (get-internal-real-time)
                         (* timeout internal-time-units-per-second))))
        (loop while (and (bt:thread-alive-p (job-thread job))
                         (< (get-internal-real-time) deadline))
              do (sleep 0.01))))
    (get-job-status manager job-id)))

(defun start-agent-job (manager &key objective cwd work-id parent-id (run-id nil)
                                     (role "investigator") (mode :read-only)
                                     inputs facts checks allowed-tools
                                     llm run-budget max-calls max-usd seconds
                                     strict-cost-p hooks base-ref replicate
                                     (exclusive t) input-digest)
  "Start an independent bounded agent job off the caller's thread and return its handle plist.
Supports manual jobs (:PARENT-ID NIL), delegated jobs, read-only investigators (strictly
limited to read/ls/find/grep), and isolated worktree writers (:MODE :WRITER with separate
Git worktree and state directory). Refuses empty/NIL tool scopes."
  (unless (and (stringp objective) (plusp (length objective)))
    (error 'cl-ag-error :format-control "Job requires a non-empty objective."))
  (let* ((resolved-tools (cond
                           (allowed-tools allowed-tools)
                           ((eq mode :read-only) *read-only-tool-names*)
                           ((eq mode :writer) *writer-tool-names*)
                           (t (error 'cl-ag-error :format-control "Unknown job mode ~s." :format-arguments (list mode)))))
         ;; Validate tool scope eagerly (rejects NIL/empty and forbidden tools like lisp/mcp_call)
         (tool-specs (progn
                       (when (and (eq mode :read-only)
                                  (some (lambda (n) (not (member n *read-only-tool-names* :test #'string=)))
                                        resolved-tools))
                         (error 'cl-ag-error :format-control "Read-only job cannot request non-read-only tools: ~s"
                                             :format-arguments (list resolved-tools)))
                       (make-local-file-tool-specs resolved-tools)))
         (role-spec (when (and (null llm) (jm-operator-role-map manager))
                      (resolve-role role (jm-operator-role-map manager)
                                    (or (jm-model-catalog manager) (load-model-specs)))))
         (job-seq (bt:with-lock-held ((jm-lock manager)) (incf (jm-seq manager))))
         (job-id (format nil "job-~d-~d" (get-universal-time) job-seq))
         (run-id (or (and (stringp run-id) (plusp (length run-id)) run-id)
                     (format nil "run-~a" job-id)))
         (wid (or work-id job-id))
         (attempt-id (format nil "att-~a" job-id))
         (attempt-ver 1)
         (base-cwd (fs:realpath-resolve (or cwd (fs:cwd))))
         (job-state-dir (format nil "~a/job-state/~a" (string-right-trim "/" (jm-state-dir manager)) job-id))
         (worktree-dir nil)
         (effective-cwd base-cwd))
    ;; Refuse starting a new job when an identical work-id is in :needs-reconciliation
    (bt:with-lock-held ((jm-lock manager))
      (maphash (lambda (jid existing)
                 (declare (ignore jid))
                 (when (and (string= (job-work-id existing) wid)
                            (eq (job-status existing) :needs-reconciliation))
                   (error 'cl-ag-error
                          :format-control "Work ~a has unreconciled job ~a; reconcile before redispatch."
                          :format-arguments (list wid (job-id existing)))))
               (jm-jobs manager)))
    ;; Writer isolation: create a separate Git worktree & separate state dir
    (when (eq mode :writer)
      (setf worktree-dir (format nil "~a/worktrees/~a" (string-right-trim "/" (jm-state-dir manager)) job-id))
      (setf effective-cwd (create-isolated-worktree base-cwd worktree-dir (or base-ref "HEAD"))))
    (ensure-directories-exist (format nil "~a/.keep" job-state-dir))
    ;; Claim durable attempt & reservation against KB if attached (in-process service or socket path)
    (when (jm-kb manager)
      (let ((reply (kb:client-request
                    (jm-kb manager)
                    (list :v 1 :op :claim
                          :request (format nil "claim-~a" job-id)
                          :data (list :work-id wid
                                      :attempt attempt-id
                                      :run run-id
                                      :role role
                                      :exclusive exclusive
                                      :replicate replicate
                                      :input-digest (or input-digest "")
                                      :check (or (first checks) "")))
                    (jm-kb-context manager))))
        (when (getf reply :error)
          (when worktree-dir (remove-isolated-worktree base-cwd worktree-dir))
          (error 'cl-ag-error :format-control "KB claim rejected for ~a: ~a (~a)"
                              :format-arguments (list wid
                                                      (getf (getf reply :error) :code)
                                                      (getf (getf reply :error) :message))))
        (setf attempt-id (or (getf (getf reply :data) :attempt) attempt-id)
              attempt-ver (or (getf (getf reply :data) :version) 1))))
    (let* ((shared-run (or run-budget
                           (bt:with-lock-held ((jm-lock manager))
                             (let* ((existing (gethash run-id (jm-run-budgets manager)))
                                    (stale-default
                                      (and existing
                                           (string= run-id "run-default")
                                           (or (and (run-budget-deadline existing)
                                                    (<= (run-budget-deadline existing) (budget-now)))
                                               (and (run-budget-max-calls existing)
                                                    (>= (run-budget-calls-used existing)
                                                        (run-budget-max-calls existing)))))))
                               (if (and existing (not stale-default))
                                   existing
                                   (setf (gethash run-id (jm-run-budgets manager))
                                         (make-shared-run-budget
                                          :id run-id
                                          :max-calls (if (string= run-id "run-default")
                                                         (max (or max-calls 16) 256)
                                                         (or max-calls 16))
                                          :max-usd max-usd
                                          :seconds (if (string= run-id "run-default")
                                                       (max (or seconds 300) 7200)
                                                       (or seconds 300))
                                          :strict-cost-p strict-cost-p)))))))
           (cancel-flag (list nil))
           (att-budget (make-attempt-budget-for-run shared-run
                                                    :id attempt-id
                                                    :role-spec role-spec
                                                    :max-calls max-calls
                                                    :max-usd max-usd
                                                    :seconds seconds
                                                    :strict-cost-p strict-cost-p
                                                    :cancel-flag cancel-flag))
           (session (make-session :cwd effective-cwd
                                  :model (or (and role-spec (getf role-spec :model))
                                             (and llm (llm-model llm))
                                             *default-model*)
                                  :reasoning-effort (or (and role-spec (getf role-spec :effort))
                                                        *default-reasoning-effort*)
                                  :title (format nil "[~a] ~a" role objective)
                                  :system-prompt (format nil "You are an isolated ~a agent (~a). Work only on the stated objective using the provided tools."
                                                         role (string-downcase (symbol-name mode)))
                                  :system-prompt-mode "replace"
                                  :autocompact-p nil))
           (job (make-agent-job :id job-id
                                :parent-id parent-id
                                :work-id wid
                                :attempt-id attempt-id
                                :attempt-version attempt-ver
                                :run-id run-id
                                :role role
                                :mode mode
                                :objective objective
                                :inputs (copy-list inputs)
                                :facts (copy-list facts)
                                :checks (copy-list checks)
                                :allowed-tools (copy-list resolved-tools)
                                :cwd effective-cwd
                                :repo-dir (when (eq mode :writer) base-cwd)
                                :worktree-dir worktree-dir
                                :state-dir job-state-dir
                                :session-id (session-id session)
                                :status :running
                                :cancel-flag cancel-flag))
           (prompt (build-job-prompt objective inputs facts checks))
           (backend (or llm (and role-spec (make-role-backend role-spec :prompt-cache-key (session-id session)))
                        (session-backend session)))
           (all-hooks (cons (make-instance 'tool-allowlist-hook :allowed-names resolved-tools) hooks)))
      (bt:with-lock-held ((jm-lock manager))
        (setf (gethash job-id (jm-jobs manager)) job)
        (persist-job-unlocked manager job))
      ;; Launch off the caller/socket-reader thread with explicit per-thread dynamic bindings!
      (setf (job-thread job)
            (bt:make-thread
             (lambda ()
               (let ((*session-cwd* effective-cwd)
                     (*session-id* (session-id session))
                     (*llm-backend* backend)
                     (*tool-scope* tool-specs)
                     (*active-hooks* all-hooks)
                     (*cancel-flag* cancel-flag)
                     (*active-attempt-budget* att-budget)
                     (*isolate-session-from-image* t))
                 (handler-case
                     (let ((answer (invoke prompt
                                           :session session
                                           :cwd effective-cwd
                                           :llm backend
                                           :tools tool-specs
                                           :hooks all-hooks)))
                       (bt:with-lock-held ((jm-lock manager))
                         (setf (job-status job) :completed
                               (job-result job) (or answer "")
                               (job-usage job) (list :calls (attempt-budget-calls-used att-budget)
                                                     :input-tokens (session-input-tokens session)
                                                     :output-tokens (session-output-tokens session)
                                                     :usd (session-cost-usd session)))
                         (persist-job-unlocked manager job)))
                   (agent-aborted (c)
                     (bt:with-lock-held ((jm-lock manager))
                       (setf (job-status job) :cancelled
                             (job-error-message job) (princ-to-string c))
                       (persist-job-unlocked manager job)))
                   (budget-exceeded (c)
                     (bt:with-lock-held ((jm-lock manager))
                       (setf (job-status job) :exhausted
                             (job-error-message job) (princ-to-string c))
                       (persist-job-unlocked manager job)))
                   (error (c)
                     (bt:with-lock-held ((jm-lock manager))
                       (setf (job-status job) :failed
                             (job-error-message job) (princ-to-string c))
                       (persist-job-unlocked manager job))))
                 ;; Report completion back to KB if attached
                 (when (jm-kb manager)
                   (ignore-errors
                     (kb:client-request
                      (jm-kb manager)
                      (list :v 1 :op :report
                            :request (format nil "report-~a" job-id)
                            :data (list :attempt attempt-id
                                        :expected-version attempt-ver
                                        :status (job-status job)
                                        :hypothesis-truth (job-hypothesis-truth job)
                                        :calls (or (getf (job-usage job) :calls) 0)
                                        :usd (or (getf (job-usage job) :usd) 0.0d0)
                                        :summary (job-result job)))
                      (jm-kb-context manager))))))
             :name (format nil "cl-ag-job-~a" job-id)))
      (job-summary-plist job))))

;;; ============================================================================
;;; Ticket J: Concise escalation packets & bounded opt-in work discovery
;;; ============================================================================

(defun build-escalation-packet (&key objective decision-id input-revision claim-ids
                                     expected observed alternatives question)
  "Construct one concise pure S-expression escalation packet for the premium architect (never includes transcripts).
Keyed by (DECISION-ID, INPUT-REVISION) so each unresolved decision escalates at most once."
  (unless (and (stringp objective) (plusp (length objective))
               (stringp question) (plusp (length question)))
    (error 'cl-ag-error :format-control "Escalation packet requires non-empty objective and question."))
  (let* ((key (format nil "~a@~a" (or decision-id "d1") (or input-revision "r1")))
         (pkt (list :objective objective
                    :decision-id (or decision-id "d1")
                    :input-revision (or input-revision "r1")
                    :claim-ids (copy-list claim-ids)
                    :expected (princ-to-string expected)
                    :observed (princ-to-string observed)
                    :alternatives (copy-list alternatives)
                    :question question)))
    (append (list :key key :digest (canonical-sexp-digest pkt)) pkt)))

(defun discover-candidate-work (kb ctx &key objective opt-in run-budget candidates-spec
                                            (allow-replication nil))
  "List relevant unanswered questions, disputes/counterexamples, and extendable unsuccessful branches
for an explicitly OPT-IN objective within RUN-BUDGET.
Never directly launches jobs from inference; suppresses accidental duplicate assignments unless
ALLOW-REPLICATION is true."
  (unless opt-in
    (return-from discover-candidate-work (values nil :not-opted-in)))
  (when (and run-budget
             (or (and (run-budget-max-calls run-budget)
                      (>= (+ (run-budget-calls-used run-budget)
                             (run-budget-calls-reserved run-budget))
                          (run-budget-max-calls run-budget)))
                 (and (run-budget-deadline run-budget)
                      (<= (- (run-budget-deadline run-budget) (budget-now)) 0.0d0))))
    (return-from discover-candidate-work (values nil :budget-exhausted)))
  (let ((found nil)
        (active-keys (make-hash-table :test #'equal))
        (verified-keys (make-hash-table :test #'equal)))
    (bt:with-lock-held ((kb:service-lock kb))
      ;; Track active & completed attempts to suppress accidental duplicates
      (maphash (lambda (aid att)
                 (declare (ignore aid))
                 (when (kb:item-visible-p att ctx)
                   (let ((k (format nil "~a|~a" (or (getf att :input-digest) "") (or (getf att :check) ""))))
                     (cond
                       ((eq (getf att :status) :active)
                        (setf (gethash k active-keys) (getf att :id)))
                       ((eq (getf att :status) :completed)
                        (setf (gethash k verified-keys) (getf att :id)))
                       ((member (getf att :status) '(:failed :exhausted))
                        ;; Failed/unsuccessful branch that a peer may extend with commit/parent lineage
                        (push (list :kind :extend-branch
                                    :work-id (format nil "extend-~a" (getf att :work-id))
                                    :parent-attempt (getf att :id)
                                    :parent-work-id (getf att :work-id)
                                    :input-digest (getf att :input-digest)
                                    :check (getf att :check)
                                    :objective (format nil "Extend unsuccessful branch ~a for ~a"
                                                       (getf att :work-id) objective))
                              found))))))
               (kb:service-attempts kb))
      ;; Surface visible disputes as counterexamples needing investigation
      (maphash (lambda (wid w)
                 (declare (ignore wid))
                 (when (kb:item-visible-p w ctx)
                   (push (list :kind :counterexample
                               :work-id (format nil "resolve-~a" (getf w :id))
                               :dispute-id (getf w :id)
                               :claim-ids (getf w :claims)
                               :input-digest (sha256-hex (getf w :id))
                               :check "fixture-build"
                               :objective (format nil "Resolve dispute ~a (~a)" (getf w :id) (getf w :reason)))
                         found)))
               (kb:service-disputes kb)))
    ;; Check caller-supplied unanswered questions / untested alternatives
    (dolist (spec candidates-spec)
      (let* ((dig (or (getf spec :input-digest) (sha256-hex (or (getf spec :work-id) ""))))
             (chk (or (getf spec :check) "fixture-build"))
             (k (format nil "~a|~a" dig chk)))
        (when (or allow-replication
                  (and (not (gethash k active-keys))
                       (not (gethash k verified-keys))))
          (push (append (list :kind (or (getf spec :kind) :unanswered-question)
                              :input-digest dig
                              :check chk)
                        spec)
                found))))
    (let ((ordered (nreverse found)))
      (values ordered (if ordered :ok :no-candidate)))))

(defun run-bounded-discovery-step (manager kb ctx &key objective opt-in run-budget cwd
                                                       candidates-spec llm
                                                       (allow-replication nil)
                                                       (cancel-flag nil)
                                                       (expected-scope nil)
                                                       (current-scope nil))
  "Execute at most ONE bounded, explicitly opted-in discovery investigation step.
Stops cleanly with status keyword when not opted-in, cancelled, scope changed, budget exhausted,
or no non-duplicate candidate remains. Never auto-replenishes budget or spawns unboundedly."
  (when (and (consp cancel-flag) (car cancel-flag))
    (return-from run-bounded-discovery-step (list :status :cancelled)))
  (when (and expected-scope current-scope (not (equal expected-scope current-scope)))
    (return-from run-bounded-discovery-step (list :status :scope-changed)))
  (multiple-value-bind (candidates reason)
      (discover-candidate-work kb ctx :objective objective :opt-in opt-in
                               :run-budget run-budget :candidates-spec candidates-spec
                               :allow-replication allow-replication)
    (unless candidates
      (return-from run-bounded-discovery-step (list :status reason :candidates 0)))
    (let* ((chosen (first candidates))
           (ctx-pkt (build-context-packet kb ctx :max-tokens 512))
           (handle (start-agent-job manager
                                    :objective (or (getf chosen :objective) objective)
                                    :cwd cwd
                                    :work-id (getf chosen :work-id)
                                    :parent-id (getf chosen :parent-attempt)
                                    :run-id (if run-budget (run-budget-id run-budget) "run-discovery")
                                    :mode :read-only
                                    :inputs (or (getf chosen :inputs) (list (getf chosen :input-digest)))
                                    :facts (list (getf ctx-pkt :text))
                                    :checks (list (or (getf chosen :check) "fixture-build"))
                                    :input-digest (getf chosen :input-digest)
                                    :replicate allow-replication
                                    :run-budget run-budget
                                    :llm llm))
           (done (wait-for-job manager (getf handle :job-id))))
      (list :status :dispatched
            :chosen chosen
            :job done))))
