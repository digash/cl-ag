;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Pure S-expression data wire codec (CL / Guile Scheme / Emacs Lisp compatible)
;;; Safe, bounded, recursive-descent data parser — NEVER calls CL READ or INTERN.
;;; ============================================================================

(defparameter *sexp-max-bytes* (* 256 1024)
  "Maximum UTF-8 byte length accepted for a bounded S-expression message.")

(defparameter *sexp-max-depth* 32
  "Maximum list nesting depth accepted for a bounded S-expression message.")

(defparameter *sexp-max-string-length* 65536
  "Maximum string literal length accepted inside a bounded S-expression message.")

(defparameter *allowed-wire-keywords*
  (let ((ht (make-hash-table :test #'equal)))
    (dolist (kw '(:v :op :request :revision :data :error :code :message :status :reason
                  ;; Operations
                  :observe :retract :lookup :explain :changes :propose :claim :report :sync :backup
                  :synced :peer-role :peers :conflicts :full-resync
                  :backup-dir :snapshot :bytes :sha256
                  :knowledge :scope :priority :description :body :order :slug :retract-old :entries
                  ;; Observation / claim fields
                  :attempt :subject :predicate :object :source :environment :at :recorded-at
                  :valid-at :claim-key :claims :claim :id :standing :current :retracted
                  :rule-id :rule-version :rule :premises :disputes :disputed :expanded :expand
                  :conclusion
                  :project :domain :visibility :origin :actor :seq :next-cursor :has-more
                  :latest-seq :since :limit :events :truncated :snapshot-seq :include-retracted
                  :for-provider
                  ;; Literal / entity refs
                  :kind :literal :datatype :iri :entity :value :raw :repo
                  ;; Work claims, attempts & budgets
                  :work-id :run :run-id :role :exclusive :replicate :reused :input-digest :check :checks
                  :job-id :attempt-id :attempt-version :cwd :result :usage :created-at
                  :budget :run-budget :calls :seconds :usd :reserve-calls :reserve-usd
                  :expected-version :hypothesis-truth :summary :owner :updated-at :started-at
                  :claims-count :disputes-count :attempts :version :parent-version
                  ;; Wiki operations
                  :title :note :supersedes :supersedes-claim :todo :todo-claim :written-to-org-p
                  :preview :query :count :results :ok-p :active-claims :retracted-claims
                  :duplicate-triples :dangling-links :target :open-actions-only
                  ;; Plans & rules
                  :plan :objective :tasks :goal :requires :inputs :assumptions :affected-tasks
                  :head :body :payload :scope :rationale :proposal :proposed :active :inactive
                  :retired :candidate :admitted :observed :inferred :asserted :open :refuted
                  :completed :failed :cancelled :exhausted :interrupted :needs-reconciliation
                  :unknown :queued :queued-count :stale :available
                  ;; Status & error codes
                  :invalid :conflict :unavailable :unsupported :cursor-expired :ok
                  ;; Escalation & discovery
                  :decision-id :input-revision :claim-ids :expected :alternatives :question
                  :digest :key :work-tree :parent-id :mode :read-only :writer))
      (setf (gethash (string-downcase (symbol-name kw)) ht) kw))
    ht)
  "Fixed allowlist of protocol keywords accepted on the S-expression wire without interning.")

(defun lookup-wire-keyword (name)
  "Resolve lowercase keyword NAME against *ALLOWED-WIRE-KEYWORDS* without interning.
Signals CONTRACT-ERROR if NAME is not in the protocol allowlist."
  (or (gethash (string-downcase name) *allowed-wire-keywords*)
      (error 'cl-ag-error
             :format-control "Unknown S-expression wire keyword :~a (untrusted interning forbidden)."
             :format-arguments (list name))))

(defun sexp-whitespace-p (ch)
  (or (char= ch #\Space) (char= ch #\Tab) (char= ch #\Newline) (char= ch #\Return)))

(defun sexp-delimiter-p (ch)
  (or (sexp-whitespace-p ch) (char= ch #\() (char= ch #\)) (char= ch #\")))

(defun parse-bounded-sexp (text &key (max-bytes *sexp-max-bytes*)
                                     (max-depth *sexp-max-depth*)
                                     (max-string-length *sexp-max-string-length*))
  "Parse a single pure-data S-expression from UTF-8 string TEXT without calling READ or INTERN.
Accepts proper lists (...), double-quoted strings, integers, floats, t, nil, #t, #f, and
allowlisted :keywords. Rejects reader macros (#.), arbitrary symbols, and oversized payloads."
  (unless (stringp text)
    (error 'cl-ag-error :format-control "S-expression payload must be a string."))
  (let ((octets (sb-ext:string-to-octets text :external-format :utf-8)))
    (when (> (length octets) max-bytes)
      (error 'cl-ag-error
             :format-control "S-expression payload exceeds limit (~d > ~d bytes)."
             :format-arguments (list (length octets) max-bytes))))
  (let ((len (length text))
        (pos 0))
    (labels ((skip-ws ()
               (loop while (and (< pos len) (sexp-whitespace-p (char text pos)))
                     do (incf pos)))
             (read-string ()
               (incf pos) ; skip opening "
               (let ((out (make-string-output-stream))
                     (count 0))
                 (loop
                   (when (>= pos len)
                     (error 'cl-ag-error :format-control "Unterminated string in S-expression."))
                   (let ((ch (char text pos)))
                     (incf pos)
                     (cond
                       ((char= ch #\")
                        (return (get-output-stream-string out)))
                       ((char= ch #\\)
                        (when (>= pos len)
                          (error 'cl-ag-error :format-control "Unterminated escape in S-expression string."))
                        (let ((esc (char text pos)))
                          (incf pos)
                          (incf count)
                          (when (> count max-string-length)
                            (error 'cl-ag-error :format-control "S-expression string exceeds max length ~d."
                                                :format-arguments (list max-string-length)))
                          (write-char (case esc
                                        (#\n #\Newline)
                                        (#\r #\Return)
                                        (#\t #\Tab)
                                        (#\" #\")
                                        (#\\ #\\)
                                        (otherwise esc))
                                      out)))
                       (t
                        (incf count)
                        (when (> count max-string-length)
                          (error 'cl-ag-error :format-control "S-expression string exceeds max length ~d."
                                              :format-arguments (list max-string-length)))
                        (write-char ch out)))))))
             (read-atom-token ()
               (let ((start pos))
                 (loop while (and (< pos len) (not (sexp-delimiter-p (char text pos))))
                       do (incf pos))
                 (subseq text start pos)))
             (parse-number-or-fail (tok)
               (cond
                 ((re:scan "^[+-]?[0-9]+$" tok)
                  (parse-integer tok))
                 ((re:scan "^[+-]?(?:[0-9]+\\.[0-9]*|\\.[0-9]+)(?:[eEdD][+-]?[0-9]+)?$|^[+-]?[0-9]+[eEdD][+-]?[0-9]+$" tok)
                  (let* ((norm (substitute #\d #\e (substitute #\d #\E (substitute #\d #\D tok))))
                         (val (ignore-errors
                                (let ((*read-eval* nil)
                                      (*read-default-float-format* 'double-float))
                                  (read-from-string norm)))))
                    (if (and (realp val)
                             (not (and (floatp val) (or (sb-ext:float-nan-p val) (sb-ext:float-infinity-p val)))))
                        (coerce val 'double-float)
                        (error 'cl-ag-error :format-control "Invalid number ~s in S-expression." :format-arguments (list tok)))))
                 (t
                  (error 'cl-ag-error :format-control "Disallowed bare symbol ~s in S-expression." :format-arguments (list tok)))))
             (read-value (depth)
               (skip-ws)
               (when (>= pos len)
                 (error 'cl-ag-error :format-control "Unexpected end of S-expression."))
               (let ((ch (char text pos)))
                 (cond
                   ((char= ch #\()
                    (when (>= depth max-depth)
                      (error 'cl-ag-error :format-control "S-expression exceeds max depth ~d." :format-arguments (list max-depth)))
                    (incf pos)
                    (let ((items nil))
                      (loop
                        (skip-ws)
                        (when (>= pos len)
                          (error 'cl-ag-error :format-control "Unterminated list in S-expression."))
                        (when (char= (char text pos) #\))
                          (incf pos)
                          (return (nreverse items)))
                        (push (read-value (1+ depth)) items))))
                   ((char= ch #\))
                    (error 'cl-ag-error :format-control "Unexpected closing parenthesis in S-expression."))
                   ((char= ch #\")
                    (read-string))
                   ((char= ch #\#)
                    (let ((tok (read-atom-token)))
                      (cond
                        ((string-equal tok "#t") t)
                        ((string-equal tok "#f") nil)
                        (t (error 'cl-ag-error :format-control "Reader macro ~s rejected in S-expression."
                                               :format-arguments (list tok))))))
                   ((char= ch #\:)
                    (let ((tok (read-atom-token)))
                      (when (<= (length tok) 1)
                        (error 'cl-ag-error :format-control "Empty keyword in S-expression."))
                      (lookup-wire-keyword (subseq tok 1))))
                   (t
                    (let ((tok (read-atom-token)))
                      (cond
                        ((string-equal tok "t") t)
                        ((string-equal tok "nil") nil)
                        (t (parse-number-or-fail tok)))))))))
      (let ((val (read-value 0)))
        (skip-ws)
        (when (< pos len)
          (error 'cl-ag-error :format-control "Trailing data after S-expression at offset ~d." :format-arguments (list pos)))
        val))))

(defun write-sexp-escaped-string (text stream)
  "Write TEXT as a single-line escaped double-quoted string compatible with CL, Guile Scheme, and Elisp."
  (write-char #\" stream)
  (loop for ch across text
        do (case ch
             (#\" (write-string "\\\"" stream))
             (#\\ (write-string "\\\\" stream))
             (#\Newline (write-string "\\n" stream))
             (#\Return (write-string "\\r" stream))
             (#\Tab (write-string "\\t" stream))
             (otherwise (write-char ch stream))))
  (write-char #\" stream))

(defun keyword-plist-p (obj)
  "Return T when OBJ is a non-empty proper list of alternating keyword/value pairs."
  (and (consp obj)
       (loop for rest on obj by #'cddr
             always (and (keywordp (car rest)) (consp (cdr rest)))
             finally (return (null rest)))))

(defun write-sexp (value stream &key canonical)
  "Write pure-data VALUE as a single-line S-expression readable by Common Lisp, Guile Scheme, and Emacs Lisp.
When CANONICAL is true, keyword plists are emitted with keys sorted alphabetically and whole floats normalized."
  (cond
    ((eq value t) (write-string "t" stream))
    ((null value) (write-string "nil" stream))
    ((keywordp value)
     (write-char #\: stream)
     (write-string (string-downcase (symbol-name value)) stream))
    ((stringp value)
     (write-sexp-escaped-string value stream))
    ((integerp value)
     (format stream "~d" value))
    ((realp value)
     (let ((d (coerce value 'double-float)))
       (if (and canonical
                (not (sb-ext:float-nan-p d))
                (not (sb-ext:float-infinity-p d))
                (= d (ftruncate d))
                (<= (abs d) (expt 2 53)))
           (format stream "~d" (truncate d))
           (let ((*read-default-float-format* 'double-float))
             (format stream "~f" d)))))
    ((and (vectorp value) (not (stringp value)))
     (write-char #\( stream)
     (loop for elem across value
           for first = t then nil
           do (unless first (write-char #\Space stream))
              (write-sexp elem stream :canonical canonical))
     (write-char #\) stream))
    ((consp value)
     (write-char #\( stream)
     (if (and canonical (keyword-plist-p value))
         (let ((pairs (loop for (k v) on value by #'cddr collect (cons k v))))
           (setf pairs (sort pairs #'string< :key (lambda (p) (symbol-name (car p)))))
           (loop for (k . v) in pairs
                 for first = t then nil
                 do (unless first (write-char #\Space stream))
                    (write-sexp k stream :canonical t)
                    (write-char #\Space stream)
                    (write-sexp v stream :canonical t)))
         (loop for elem in value
               for first = t then nil
               do (unless first (write-char #\Space stream))
                  (write-sexp elem stream :canonical canonical)))
     (write-char #\) stream))
    (t
     (error 'cl-ag-error
            :format-control "Unsupported value for pure S-expression encoding: ~s"
            :format-arguments (list value)))))

(defun sexp->string (value &key canonical)
  "Encode pure-data VALUE into a single-line S-expression string."
  (with-output-to-string (out)
    (write-sexp value out :canonical canonical)))

(defun canonical-sexp-string (value)
  "Return deterministic canonical single-line S-expression string for VALUE."
  (sexp->string value :canonical t))

(defun canonical-sexp-digest (value)
  "Return lowercase SHA-256 hex digest of VALUE's canonical S-expression."
  (sha256-hex (canonical-sexp-string value)))
