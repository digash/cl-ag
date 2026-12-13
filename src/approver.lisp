;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *approver* nil
  "Active CLOS auto-approver instance for higher-risk command evaluation.")

(defvar *human-approval-fn* nil
  "Optional callback (LAMBDA (TITLE DETAIL &KEY ARGV CWD REASON)) returning :ALLOW-ALWAYS,
truthy (:ALLOW-ONCE or T), or NIL.")

(defvar *session-allowed-commands* nil
  "Optional equal hash table of normalized command approval keys granted for the active session.")

(defvar *permission-mode* "normal"
  "Permission mode of the innermost INVOKE: \"normal\", \"plan\", \"auto\", or \"bypassPermissions\".")

(defvar *bypass-permissions-allowed* nil
  "True only when this process was started with --permission-mode bypassPermissions.
ACP session/set_mode cannot enable bypassPermissions without it.")

(defun bypass-permissions-active-p ()
  "Return true when the active mode is bypassPermissions and this process allowed it at startup."
  (and *bypass-permissions-allowed* (string= *permission-mode* "bypassPermissions")))

(defun auto-permission-mode-p ()
  "Return true when the active permission mode is auto, where escalations are decided without asking a human."
  (string= *permission-mode* "auto"))

(defun effective-authorization-tier (tier read-only)
  "Return the tier that TIER runs as under the active permission mode.
Hard denies and allows are unchanged. Read-only (plan) sessions are unchanged. Bypass runs
every non-denied command without a prompt. Auto sends human-confirmed commands to the auto-approver,
which decides every escalation itself and never asks a human."
  (cond ((or read-only (member tier '(:deny :allow))) tier)
        ((bypass-permissions-active-p) :bypass)
        ((and (auto-permission-mode-p) (eq tier :ask-human)) :auto-approve)
        (t tier)))

(defvar *audit-log-fn* nil
  "Optional callback (LAMBDA (RECORD)) recording every command authorization decision.")

(defvar *current-task* ""
  "Current user request or turn goal supplied as context to the auto-approver.")

(defvar *recent-user-tasks* nil
  "Recent user turn prompts in chronological order supplied as scope context to the auto-approver.")

(defun read-project-instructions (cwd &optional (max-chars 10000))
  "Read bounded AGENTS.md workflow guidance from CWD for the auto-approver context, or return NIL."
  (when (and (stringp cwd) (plusp (length cwd)))
    (let ((path (format nil "~a/AGENTS.md" (string-right-trim "/" cwd))))
      (when (probe-file path)
        (handler-case
            (let ((text (uiop:read-file-string path)))
              (if (> (length text) max-chars)
                  (format nil "~a~%[AGENTS.md truncated]" (subseq text 0 max-chars))
                  text))
          (error () nil))))))

(defun session-command-allowed-p (argv &optional (table *session-allowed-commands*))
  "Return true when ARGV's normalized approval key has been allowed for the current session."
  (and (hash-table-p table)
       (consp argv)
       (not (null (gethash (command-approval-key argv) table)))))

(defun remember-session-command (argv &optional (table *session-allowed-commands*))
  "Record ARGV's normalized approval key in TABLE for the remainder of the session."
  (when (and (hash-table-p table) (consp argv))
    (let ((key (command-approval-key argv)))
      (setf (gethash key table) t)
      key)))

(defclass base-approver () ()
  (:documentation "Abstract base class for higher-risk command auto-approvers."))

(defclass mock-approver (base-approver)
  ((handler :initarg :handler :reader mock-approver-handler))
  (:documentation "Deterministic offline approver calling HANDLER with each request plist."))

(defgeneric evaluate-approval (approver request)
  (:documentation "Evaluate higher-risk command REQUEST plist and return an approval plist
containing :DECISION (:APPROVE, :ASK-HUMAN, or :DENY), :CONFIDENCE, :REASON, and :DIGEST."))

(defmethod evaluate-approval ((approver mock-approver) request)
  "Invoke the deterministic mock handler and ensure :DIGEST is preserved."
  (let ((result (funcall (mock-approver-handler approver) request)))
    (if (getf result :digest)
        result
        (append result (list :digest (getf request :digest))))))

(defun emit-audit-record (record)
  "Forward authorization RECORD to *AUDIT-LOG-FN* when bound."
  (when *audit-log-fn*
    (funcall *audit-log-fn* record)))

(defun human-may-be-asked-p ()
  "Return true when *HUMAN-APPROVAL-FN* may prompt. Auto mode never asks a human, so the auto-approver alone decides escalations."
  (and *human-approval-fn* (not (auto-permission-mode-p))))

(defun authorize-command (argv cwd &key repo-summary (task *current-task*)
                                        (recent-tasks *recent-user-tasks*)
                                        (project-instructions nil project-instructions-p)
                                        (approver *approver*)
                                        (read-only (or *read-only-mode* fs:*read-only-p*)))
  "Run ARGV through the 4-tier gate (hard deny, auto-allow, auto-approver, human prompt).
Returns (VALUES ALLOWED-P OUTCOME-PLIST) and records an audit entry."
  (let ((digest (request-digest argv cwd repo-summary)))
    (multiple-value-bind (tier reason) (classify-command argv :read-only read-only :cwd cwd)
      (labels ((finish (allowed decision detail &optional confidence)
               "Emit audit metadata and return (VALUES ALLOWED PLIST)."
               (let ((record (list :timestamp (iso-timestamp)
                                   :argv argv
                                   :cwd cwd
                                   :tier tier
                                   :decision decision
                                   :allowed allowed
                                   :reason detail
                                   :confidence confidence
                                   :digest digest)))
                 (emit-audit-record record)
                 (values allowed record)))
             (ask-human (title detail &optional confidence)
               "Prompt *HUMAN-APPROVAL-FN* and record session allow when :ALLOW-ALWAYS is returned."
               (let ((outcome (funcall *human-approval-fn* title detail
                                       :argv argv :cwd cwd :reason detail)))
                 (cond
                   ((eq outcome :allow-always)
                    (remember-session-command argv)
                    (finish t :human-approved-always
                            (format nil "~a (allowed for session: ~a)." detail (command-approval-key argv))
                            confidence))
                   (outcome
                    (finish t :human-approved detail confidence))
                   (t
                    (finish nil :human-denied detail confidence))))))
        (ecase (effective-authorization-tier tier read-only)
          (:deny
           (finish nil :deny reason))
          (:allow
           (finish t :allow reason))
          (:bypass
           (finish t :bypass-approved "Bypass permissions mode allows this command without a prompt."))
          (:auto-approve
           (if (session-command-allowed-p argv)
               (finish t :session-allowed
                       (format nil "Allowed for session (~a)." (command-approval-key argv)))
               (let* ((instructions (if project-instructions-p
                                        project-instructions
                                        (read-project-instructions cwd)))
                      (req (list :argv argv :cwd cwd :task task
                                 :recent-tasks recent-tasks
                                 :project-instructions instructions
                                 :repo-summary repo-summary :digest digest))
                      (verdict (if approver
                                   (evaluate-approval approver req)
                                   (list :decision :ask-human :confidence 0.0 :digest digest
                                         :reason "No auto-approver configured; escalating to human.")))
                      (decision (getf verdict :decision))
                      (verdict-digest (getf verdict :digest))
                      (detail (or (getf verdict :reason) reason))
                      (confidence (getf verdict :confidence)))
                 (cond
                   ((and (eq decision :approve) (equal verdict-digest digest))
                    (finish t :auto-approved detail confidence))
                   ((eq decision :deny)
                    (finish nil :auto-denied detail confidence))
                   ((human-may-be-asked-p)
                    (ask-human (format nil "Run ~a" (first argv))
                               (format nil "~{~a~^ ~}~%Directory: ~a~%Reason: ~a" argv cwd detail)
                               confidence))
                   (t
                    (finish nil :escalated-denied
                            (format nil "~a (no interactive approval handler)." detail)
                            confidence))))))
          (:ask-human
           (cond
             ((session-command-allowed-p argv)
              (finish t :session-allowed
                      (format nil "Allowed for session (~a)." (command-approval-key argv))))
             ((human-may-be-asked-p)
              (ask-human (format nil "Confirm ~a" (first argv))
                         (format nil "~{~a~^ ~}~%Directory: ~a~%Reason: ~a" argv cwd reason)))
             (t
              (finish nil :escalated-denied
                      (format nil "~a (no interactive approval handler)." reason))))))))))

(defparameter *mcp-read-only-name-scanner*
  (re:create-scanner
   "(?:^|[_-])(get|list|search|read|fetch|query|find|describe|show|view|lookup|info|status|check|count|inspect)(?:$|[_-])"
   :case-insensitive-mode t)
  "Pattern matching read-only MCP tool names that do not require mutating approval.")

(defun mcp-read-only-tool-name-p (tool-name)
  "Return true when MCP TOOL-NAME indicates a read-only query tool."
  (and (stringp tool-name)
       (not (null (re:scan *mcp-read-only-name-scanner* tool-name)))))

(defun authorize-mcp-call (server-name tool-name arguments &key (cwd (fs:cwd))
                                                               (task *current-task*)
                                                               (recent-tasks *recent-user-tasks*)
                                                               (approver *approver*))
  "Authorize an MCP tool invocation, auto-allowing read-only tool names and gating
mutating MCP calls through session grants, the auto-approver, or *HUMAN-APPROVAL-FN*."
  (let* ((key (format nil "mcp ~a/~a" server-name tool-name))
         (args-json (if arguments (json:stringify arguments) "{}"))
         (argv (list "mcp" server-name tool-name args-json))
         (digest (request-digest argv cwd)))
    (flet ((finish (allowed decision detail &optional confidence)
             "Emit audit metadata and return (VALUES ALLOWED RECORD)."
             (let ((record (list :timestamp (iso-timestamp)
                                 :argv argv
                                 :cwd cwd
                                 :tier (if (mcp-read-only-tool-name-p tool-name) :allow :auto-approve)
                                 :decision decision
                                 :allowed allowed
                                 :reason detail
                                 :confidence confidence
                                 :digest digest)))
               (emit-audit-record record)
               (values allowed record))))
      (cond
        ((or *read-only-mode* fs:*read-only-p*)
         (if (mcp-read-only-tool-name-p tool-name)
             (finish t :allow "Read-only MCP query tool.")
             (finish nil :deny "Plan mode is active (read-only); mutating MCP tool calls are blocked.")))
        ((mcp-read-only-tool-name-p tool-name)
         (finish t :allow "Read-only MCP query tool."))
        ((bypass-permissions-active-p)
         (finish t :bypass-approved "Bypass permissions mode allows this MCP call without a prompt."))
        ((and (hash-table-p *session-allowed-commands*)
              (gethash key *session-allowed-commands*))
         (finish t :session-allowed (format nil "Allowed for session (~a)." key)))
        (t
         (let* ((instructions (read-project-instructions cwd))
                (req (list :argv argv :cwd cwd :task task
                           :recent-tasks recent-tasks
                           :project-instructions instructions
                           :repo-summary "" :digest digest))
                (verdict (if approver
                             (evaluate-approval approver req)
                             (list :decision :ask-human :confidence 0.0 :digest digest
                                   :reason "No auto-approver configured for mutating MCP call.")))
                (decision (getf verdict :decision))
                (verdict-digest (getf verdict :digest))
                (detail (or (getf verdict :reason) "Mutating MCP tool call requires approval."))
                (confidence (getf verdict :confidence)))
           (cond
             ((and (eq decision :approve) (equal verdict-digest digest))
              (finish t :auto-approved detail confidence))
             ((eq decision :deny)
              (finish nil :auto-denied detail confidence))
             ((human-may-be-asked-p)
              (let ((outcome (funcall *human-approval-fn*
                                      (format nil "MCP ~a/~a" server-name tool-name)
                                      (format nil "Server: ~a~%Tool: ~a~%Arguments: ~a~%Reason: ~a"
                                              server-name tool-name args-json detail)
                                      :argv argv :cwd cwd :reason detail)))
                (cond
                  ((eq outcome :allow-always)
                   (when (hash-table-p *session-allowed-commands*)
                     (setf (gethash key *session-allowed-commands*) t))
                   (finish t :human-approved-always
                           (format nil "~a (allowed for session: ~a)." detail key)
                           confidence))
                  (outcome
                   (finish t :human-approved detail confidence))
                  (t
                   (finish nil :human-denied detail confidence)))))
             (t
              (finish nil :escalated-denied
                      (format nil "~a (no interactive approval handler)." detail)
                      confidence)))))))))
