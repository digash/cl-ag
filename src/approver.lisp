;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

(defvar *approver* nil
  "Site approver instance that judges host-exit and mutating MCP calls in auto mode.")

(defparameter *permission-modes* '("auto" "bypassPermissions")
  "Permission modes a controller can run.")

(defvar *permission-mode* "auto"
  "Permission mode of this controller's project image, shared by every session it serves.
Change it with SET-PERMISSION-MODE; sessions never rebind it.")

(defun set-permission-mode (mode)
  "Set the shared permission mode to MODE and return it; signal CL-AG-ERROR for unknown modes."
  (unless (member mode *permission-modes* :test #'equal)
    (error 'cl-ag-error :format-control "Unsupported permission mode: ~a"
                        :format-arguments (list mode)))
  (setf *permission-mode* mode))

(defun bypass-permissions-p ()
  "Return true when the shared permission mode is bypassPermissions."
  (string= *permission-mode* "bypassPermissions"))

(defvar *audit-log-fn* nil
  "Optional callback (LAMBDA (RECORD)) recording every host-exit and MCP authorization decision.")

(defvar *user-requests* nil
  "Controller-held recent user requests of every session in the project, newest first.")

(defvar *user-requests-lock* (bt:make-lock "cl-ag-user-requests")
  "Lock guarding *USER-REQUESTS*.")

(defparameter *user-request-limit* 10
  "Number of recent user requests kept for the approver.")

(defun record-user-request (text &key (max-chars 500))
  "Record user request TEXT, as it arrived from a front end, for the approver.
TEXT is truncated to MAX-CHARS; blank text is ignored."
  (let ((trimmed (string-trim '(#\Space #\Tab #\Newline #\Return) (or text ""))))
    (when (plusp (length trimmed))
      (let ((entry (if (> (length trimmed) max-chars)
                       (format nil "~a..." (subseq trimmed 0 (- max-chars 3)))
                       trimmed)))
        (bt:with-lock-held (*user-requests-lock*)
          (let ((list (cons entry *user-requests*)))
            (setf *user-requests* (subseq list 0 (min (length list) *user-request-limit*)))))
        entry))))

(defun recent-user-requests (&optional (limit 5))
  "Return up to LIMIT recent user requests of every session in the project, oldest first."
  (let ((list (bt:with-lock-held (*user-requests-lock*) *user-requests*)))
    (reverse (subseq list 0 (min limit (length list))))))

(defun read-user-instructions (&optional (max-chars 10000))
  "Read bounded global policy and instruction entries from KB (scope=\"global\" only),
falling back to ~/.config/cl-ag/AGENTS.md when KB is offline or empty.
Project-scoped instructions are never read here, so repository text cannot widen what the approver allows."
  (let* ((kb-sym (find-symbol "*CONTROLLER-KB*" :cl-ag))
         (kb (and kb-sym (boundp kb-sym) (symbol-value kb-sym)))
         (kb-text
           (when (and kb (fboundp 'kb-render-always-instructions))
             (ignore-errors
               (let ((ctx (kb:make-client-context :actor "approver"
                                                  :project "global"
                                                  :domain (kb:service-domain-of kb)
                                                  :allowed-projects '("global" "default")
                                                  :visibility :domain
                                                  :provider-disclosable t
                                                  :for-provider t
                                                  :origin "approver")))
                 (kb-render-always-instructions kb ctx "global"
                                                :kinds '("policy" "instruction")
                                                :max-chars max-chars))))))
    (or kb-text
        (let ((path (uiop:subpathname (user-homedir-pathname) ".config/cl-ag/AGENTS.md")))
          (when (probe-file path)
            (handler-case
                (let ((text (uiop:read-file-string path)))
                  (if (> (length text) max-chars)
                      (format nil "~a~%[AGENTS.md truncated]" (subseq text 0 max-chars))
                      text))
              (error () nil)))))))

(defclass base-approver () ()
  (:documentation "Abstract base class for site approvers."))

(defclass mock-approver (base-approver)
  ((handler :initarg :handler :reader mock-approver-handler))
  (:documentation "Deterministic offline approver calling HANDLER with each request plist."))

(defgeneric evaluate-approval (approver request)
  (:documentation "Judge REQUEST plist (:ARGV :CWD :TASK :RECENT-TASKS :USER-INSTRUCTIONS
:REPO-SUMMARY :DIGEST) and return a plist with :DECISION (:APPROVE or :DENY), :CONFIDENCE,
:REASON and :DIGEST. Anything but :APPROVE with the request's digest denies."))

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

(defparameter *explicit-human-approval-scanner*
  (re:create-scanner
   "(?:^|\\W)(?:approved?|i\\s+approve|go\\s+ahead|proceed|do\\s+it|run\\s+it)(?:$|\\W)"
   :case-insensitive-mode t)
  "Pattern matching explicit human operator approval in the controller-held latest user task.")

(defparameter *explicit-human-approval-negation-scanner*
  (re:create-scanner
   "(?:^|\\W)(?:not|don't|do\\s+not|never|no)\\s+(?:approved?|go\\s+ahead|proceed|do\\s+it|run\\s+it)(?:$|\\W)"
   :case-insensitive-mode t)
  "Pattern rejecting negated approval phrases in the latest user task.")

(defun explicit-human-approval-p (task)
  "Return true when controller-held latest user TASK contains an explicit unnegated human approval."
  (and (stringp task)
       (plusp (length task))
       (not (null (re:scan *explicit-human-approval-scanner* task)))
       (null (re:scan *explicit-human-approval-negation-scanner* task))))

(defun latest-user-request ()
  "Return the most recent controller-held user request, or NIL when none has been recorded."
  (bt:with-lock-held (*user-requests-lock*)
    (first *user-requests*)))

(defun approver-request (argv cwd &key repo-summary)
  "Build the approver request plist for ARGV in CWD from controller-held state only."
  (let ((recent (recent-user-requests)))
    (list :argv argv :cwd cwd
          :task (or (first (last recent)) "")
          :recent-tasks recent
          :user-instructions (read-user-instructions)
          :repo-summary (or repo-summary "")
          :digest (request-digest argv cwd repo-summary))))

(defun judge-host-request (argv cwd &key repo-summary (approver *approver*))
  "Judge ARGV run in CWD under the shared mode and return (VALUES ALLOWED-P AUDIT-RECORD).
Bypass allows without checks. Auto applies the fixed denies, then honors explicit human approval
in the controller-held latest user request, and otherwise calls APPROVER, which must approve
with the request digest; with no approver the call is denied."
  (let ((digest (request-digest argv cwd repo-summary)))
    (flet ((finish (allowed decision reason &optional confidence)
             "Emit and return the audit record for this decision."
             (let ((record (list :timestamp (iso-timestamp) :argv argv :cwd cwd
                                 :mode *permission-mode* :decision decision :allowed allowed
                                 :reason reason :confidence confidence :digest digest)))
               (emit-audit-record record)
               (values allowed record))))
      (let ((denied (unless (bypass-permissions-p) (fixed-deny-reason argv cwd))))
        (cond
          ((bypass-permissions-p)
           (finish t :bypass "Bypass permissions mode runs host calls unchecked."))
          (denied
           (finish nil :deny denied))
          ((null approver)
           (finish nil :no-approver "No approver configured; auto mode denies host calls."))
          ((explicit-human-approval-p (latest-user-request))
           (finish t :user-approved "Approved by explicit human operator confirmation." 1.0))
          (t
           (let* ((verdict (evaluate-approval approver
                                              (approver-request argv cwd :repo-summary repo-summary)))
                  (reason (or (getf verdict :reason) "Approver gave no reason."))
                  (confidence (getf verdict :confidence)))
             (if (and (eq (getf verdict :decision) :approve)
                      (equal (getf verdict :digest) digest))
                 (finish t :approved reason confidence)
                 (finish nil :approver-denied reason confidence)))))))))

(defparameter *mcp-read-only-name-scanner*
  (re:create-scanner
   "(?:^|[_-])(get|list|search|read|fetch|query|find|describe|show|view|lookup|info|status|check|count|inspect)(?:$|[_-])"
   :case-insensitive-mode t)
  "Pattern matching read-only MCP tool names that do not require mutating approval.")

(defun mcp-read-only-tool-name-p (tool-name)
  "Return true when MCP TOOL-NAME indicates a read-only query tool."
  (and (stringp tool-name)
       (not (null (re:scan *mcp-read-only-name-scanner* tool-name)))))

(defun authorize-mcp-call (server-name tool-name arguments &key (cwd (fs:cwd)) (approver *approver*))
  "Authorize an MCP tool call and return (VALUES ALLOWED-P AUDIT-RECORD).
Read-only tool names are allowed; a mutating call is judged like a host-exit call."
  (let ((argv (list "mcp" server-name tool-name (if arguments (json:stringify arguments) "{}"))))
    (if (mcp-read-only-tool-name-p tool-name)
        (let ((record (list :timestamp (iso-timestamp) :argv argv :cwd cwd :mode *permission-mode*
                            :decision :allow :allowed t :reason "Read-only MCP query tool."
                            :digest (request-digest argv cwd))))
          (emit-audit-record record)
          (values t record))
        (judge-host-request argv cwd :approver approver))))
