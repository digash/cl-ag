;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket C: Compact vocabulary, bounded JSON, identity & plan validation (v1)
;;; ============================================================================

(define-condition contract-error (cl-ag-error)
  ((code :initarg :code :initform :invalid :reader contract-error-code)
   (details :initarg :details :initform nil :reader contract-error-details))
  (:documentation "Signaled when a v1 plan, observation, rule, or vocabulary contract is violated."))

(defun contract-fail (code format-control &rest args)
  "Signal a CONTRACT-ERROR with keyword CODE and formatted message."
  (error 'contract-error
         :code code
         :format-control format-control
         :format-arguments args))

;;; ----------------------------------------------------------------------------
;;; Bounded JSON & canonical digests
;;; ----------------------------------------------------------------------------

(defparameter *kb-max-json-bytes* (* 256 1024)
  "Maximum UTF-8 byte length accepted for a v1 contract JSON payload.")

(defparameter *kb-max-json-depth* 16
  "Maximum nesting depth accepted for a v1 contract JSON payload.")

(defparameter *kb-max-string-length* 16384
  "Maximum string length accepted inside a v1 contract JSON payload.")

(defun parse-bounded-json (text &key (max-bytes *kb-max-json-bytes*)
                                     (max-depth *kb-max-json-depth*)
                                     (max-string-length *kb-max-string-length*))
  "Parse JSON string TEXT enforcing byte size, depth, and string length limits.
Signals CONTRACT-ERROR with :LIMIT or :INVALID on violation."
  (unless (stringp text)
    (contract-fail :invalid "JSON payload must be a string."))
  (let ((octets (sb-ext:string-to-octets text :external-format :utf-8)))
    (when (> (length octets) max-bytes)
      (contract-fail :limit "JSON payload exceeds maximum size (~d > ~d bytes)."
                     (length octets) max-bytes)))
  (handler-case
      (json:parse text :max-depth max-depth :max-string-length max-string-length)
    (error (c)
      (contract-fail :invalid "Malformed or oversized JSON payload: ~a" c))))

(defun canonical-json-write (value stream)
  "Write VALUE in deterministic canonical JSON (sorted object keys, no extra whitespace) to STREAM."
  (cond
    ((hash-table-p value)
     (let ((keys (sort (loop for k being the hash-keys of value collect k) #'string<)))
       (write-char #\{ stream)
       (loop for key in keys
             for first = t then nil
             do (unless first (write-char #\, stream))
                (json:stringify (princ-to-string key) :stream stream)
                (write-char #\: stream)
                (canonical-json-write (gethash key value) stream))
       (write-char #\} stream)))
    ((and (vectorp value) (not (stringp value)))
     (write-char #\[ stream)
     (loop for elem across value
           for first = t then nil
           do (unless first (write-char #\, stream))
              (canonical-json-write elem stream))
     (write-char #\] stream))
    ((eq value t) (write-string "true" stream))
    ((eq value nil) (write-string "false" stream))
    ((eq value 'null) (write-string "null" stream))
    ((stringp value) (json:stringify value :stream stream))
    ((integerp value) (format stream "~d" value))
    ((realp value)
     (let ((d (coerce value 'double-float)))
       (if (and (not (sb-ext:float-nan-p d))
                (not (sb-ext:float-infinity-p d))
                (= d (ftruncate d))
                (<= (abs d) (expt 2 53)))
           (format stream "~d" (truncate d))
           (json:stringify d :stream stream))))
    (t
     (contract-fail :invalid "Unsupported value for canonical JSON encoding: ~s" value))))

(defun canonical-json-string (value)
  "Return the deterministic canonical JSON string representation of VALUE."
  (with-output-to-string (out)
    (canonical-json-write value out)))

(defun canonical-payload-digest (value)
  "Return the lowercase SHA-256 hex digest of VALUE's canonical JSON representation."
  (sha256-hex (canonical-json-string value)))

;;; ----------------------------------------------------------------------------
;;; Executable-input guard
;;; ----------------------------------------------------------------------------

(defparameter *executable-string-scanner*
  (re:create-scanner "(?:^|\\s)(?:#\\.|#\\(|\\((?:eval|funcall|apply|load|compile|lambda|defun|defmacro|sb-ext:|uiop:|posix:|sb-posix:))")
  "Scanner flagging Lisp reader-eval or executable form syntax in untrusted contract strings.")

(defun reject-executable-string (value field-name)
  "Reject strings containing Lisp reader-eval or executable form prefixes in FIELD-NAME."
  (when (and (stringp value)
             (or (search "#." value)
                 (re:scan *executable-string-scanner* value)))
    (contract-fail :invalid "Executable syntax rejected in ~a." field-name))
  value)

;;; ----------------------------------------------------------------------------
;;; Vocabulary namespaces, exact-case expansion/compaction, literals vs entities
;;; ----------------------------------------------------------------------------

(defparameter *standard-namespaces*
  '(("rdf"     . "http://www.w3.org/1999/02/22-rdf-syntax-ns#")
    ("rdfs"    . "http://www.w3.org/2000/01/rdf-schema#")
    ("prov"    . "http://www.w3.org/ns/prov#")
    ("earl"    . "http://www.w3.org/ns/earl#")
    ("skos"    . "http://www.w3.org/2004/02/skos/core#")
    ("dcterms" . "http://purl.org/dc/terms/"))
  "Standard case-sensitive namespace prefix to IRI base mappings.")

(defparameter *core-vocabulary-terms*
  '("rdf:type"
    "prov:used"
    "prov:wasGeneratedBy"
    "prov:wasInformedBy"
    "prov:wasDerivedFrom"
    "prov:wasAssociatedWith"
    "earl:result"
    "earl:outcome"
    "earl:failed"
    "earl:passed"
    "earl:cantTell"
    "earl:inapplicable"
    "earl:untested"
    "dcterms:references")
  "Core v1 vocabulary compact identifiers (exact case).")

(defparameter *source-namespaces*
  '(("code"     . "urn:cl-ag:source:code:")
    ("org"      . "urn:cl-ag:source:org:")
    ("git"      . "urn:cl-ag:source:git:")
    ("fixture"  . "urn:cl-ag:source:fixture:")
    ("kb"       . "urn:cl-ag:kb:"))
  "Source-specific non-standard namespace prefixes kept distinct from standard ontologies.")

(defparameter *curie-local-scanner*
  (re:create-scanner "^[A-Za-z_][A-Za-z0-9._-]*$")
  "Scanner matching safe exact-case local names in compact vocabulary identifiers.")

(defun full-iri-p (text)
  "Return T when TEXT is an already-expanded HTTP(S) or URN IRI."
  (and (stringp text)
       (or (uiop:string-prefix-p "http://" text)
           (uiop:string-prefix-p "https://" text)
           (uiop:string-prefix-p "urn:" text))))

(defun expand-term (term &key (extra-namespaces nil) (allow-source-prefixes t))
  "Expand compact vocabulary identifier TERM into its canonical IRI by exact case.
Signals CONTRACT-ERROR on unknown prefix, malformed local name, or ambiguous mapping.
Never interns symbols."
  (unless (and (stringp term) (plusp (length term)))
    (contract-fail :invalid "Vocabulary term must be a non-empty string: ~s" term))
  (reject-executable-string term "vocabulary term")
  (when (full-iri-p term)
    (return-from expand-term term))
  (let ((colon (position #\: term)))
    (unless colon
      (contract-fail :invalid "Vocabulary term missing namespace prefix: ~s" term))
    (let* ((prefix (subseq term 0 colon))
           (local (subseq term (1+ colon)))
           (table (append extra-namespaces
                          *standard-namespaces*
                          (when allow-source-prefixes *source-namespaces*)))
           (matches (remove-if-not (lambda (pair) (string= (car pair) prefix)) table)))
      (unless (and (plusp (length local))
                   (re:scan *curie-local-scanner* local))
        (contract-fail :invalid "Invalid local name in compact term: ~s" term))
      (cond
        ((null matches)
         (contract-fail :invalid "Unknown vocabulary prefix ~s in ~s." prefix term))
        ((> (length (remove-duplicates (mapcar #'cdr matches) :test #'string=)) 1)
         (contract-fail :conflict "Ambiguous namespace mapping for prefix ~s." prefix))
        (t
         (concatenate 'string (cdar matches) local))))))

(defun compact-term (iri &key (extra-namespaces nil) (allow-source-prefixes t))
  "Compact canonical IRI back into its exact-case prefix:local form, or return IRI unchanged if no prefix matches."
  (unless (and (stringp iri) (plusp (length iri)))
    (contract-fail :invalid "IRI must be a non-empty string: ~s" iri))
  (let* ((table (append extra-namespaces
                        *standard-namespaces*
                        (when allow-source-prefixes *source-namespaces*)))
         ;; Sort longest base first to avoid prefix shadowing
         (sorted (sort (copy-list table) #'> :key (lambda (pair) (length (cdr pair))))))
    (dolist (pair sorted iri)
      (when (uiop:string-prefix-p (cdr pair) iri)
        (let ((local (subseq iri (length (cdr pair)))))
          (when (and (plusp (length local))
                     (re:scan *curie-local-scanner* local))
            (return-from compact-term (concatenate 'string (car pair) ":" local))))))))

(defun make-entity-ref (id &key project repo-id)
  "Construct a structured entity reference plist distinct from a literal value."
  (unless (and (stringp id) (plusp (length id)))
    (contract-fail :invalid "Entity ID must be a non-empty string."))
  (reject-executable-string id "entity id")
  (let ((expanded (if (or (full-iri-p id) (position #\: id))
                      (expand-term id)
                      (if (or project repo-id)
                          (format nil "urn:cl-ag:entity:~a:~a" (or repo-id project) id)
                          (format nil "urn:cl-ag:entity:~a" id)))))
    (list :kind :entity :iri expanded :raw id :repo repo-id :project project)))

(defun make-typed-literal (value &optional (datatype "xsd:string"))
  "Construct a structured literal value plist distinct from an entity reference.
Inert text/markdown literals allow prose containing code snippets while still rejecting reader-eval syntax."
  (when (stringp value)
    (if (string= datatype "text/markdown")
        (when (search "#." value)
          (contract-fail :invalid "Executable syntax rejected in literal value."))
        (reject-executable-string value "literal value")))
  (list :kind :literal :value value :datatype datatype))

(defun entity-ref-p (obj)
  "Return T when OBJ is a structured entity reference."
  (and (listp obj) (eq (getf obj :kind) :entity) (stringp (getf obj :iri))))

(defun typed-literal-p (obj)
  "Return T when OBJ is a structured typed literal."
  (and (listp obj) (eq (getf obj :kind) :literal)))

(defun parse-rdf-term (raw &key project repo-id)
  "Parse RAW term (pure S-expression (:literal V :datatype D) / (:iri S) / string / atom,
or external JSON hash-table) into an entity ref or typed literal."
  (cond
    ((and (listp raw) (eq (getf raw :kind) :literal))
     raw)
    ((and (listp raw) (eq (getf raw :kind) :entity))
     raw)
    ((and (listp raw) (member :literal raw))
     (make-typed-literal (getf raw :literal) (or (getf raw :datatype) "xsd:string")))
    ((and (listp raw) (stringp (getf raw :iri)))
     (make-entity-ref (getf raw :iri) :project project :repo-id repo-id))
    ((hash-table-p raw)
     (cond
       ((nth-value 1 (gethash "literal" raw))
        (make-typed-literal (gethash "literal" raw)
                            (or (gethash "datatype" raw) "xsd:string")))
       ((stringp (gethash "iri" raw))
        (make-entity-ref (gethash "iri" raw) :project project :repo-id repo-id))
       (t
        (contract-fail :invalid "Term object must carry either \"literal\" or \"iri\"."))))
    ((stringp raw)
     (make-entity-ref raw :project project :repo-id repo-id))
    ((or (numberp raw) (eq raw t) (eq raw nil))
     (make-typed-literal raw (cond ((integerp raw) "xsd:integer")
                                   ((realp raw) "xsd:double")
                                   (t "xsd:boolean"))))
    (t
     (contract-fail :invalid "Unsupported RDF term value: ~s" raw))))

(defun serialize-rdf-term-sexp (term &key (compact t))
  "Serialize structured entity ref or typed literal TERM as a pure S-expression."
  (cond
    ((entity-ref-p term)
     (if compact (compact-term (getf term :iri)) (getf term :iri)))
    ((typed-literal-p term)
     (list :literal (getf term :value) :datatype (or (getf term :datatype) "xsd:string")))
    (t
     (contract-fail :invalid "Expected entity ref or typed literal, got ~s." term))))

(defun serialize-rdf-term (term &key compact)
  "Serialize structured entity ref or typed literal TERM back to JSON-compatible value."
  (cond
    ((entity-ref-p term)
     (if compact
         (compact-term (getf term :iri))
         (getf term :iri)))
    ((typed-literal-p term)
     (json-object "literal" (getf term :value)
                  "datatype" (or (getf term :datatype) "xsd:string")))
    (t
     (contract-fail :invalid "Expected entity ref or typed literal, got ~s." term))))

;;; ----------------------------------------------------------------------------
;;; Cross-project identity & normalized claim keys
;;; ----------------------------------------------------------------------------

(defun make-repo-entity-id (repo-id relative-path &optional revision)
  "Construct a globally distinct entity IRI for RELATIVE-PATH inside REPO-ID (optionally at REVISION).
Two repositories with the same relative path always receive distinct IRIs."
  (unless (and (stringp repo-id) (plusp (length repo-id)))
    (contract-fail :invalid "repo-id must be a non-empty string."))
  (unless (and (stringp relative-path) (plusp (length relative-path)))
    (contract-fail :invalid "relative-path must be a non-empty string."))
  (reject-executable-string repo-id "repo-id")
  (reject-executable-string relative-path "relative-path")
  (let ((clean-path (string-left-trim "/" relative-path)))
    (if (and (stringp revision) (plusp (length revision)))
        (format nil "urn:cl-ag:repo:~a@~a:~a" repo-id revision clean-path)
        (format nil "urn:cl-ag:repo:~a:~a" repo-id clean-path))))

(defun normalize-claim-key (&key subject predicate object project repo revision environment attempt)
  "Build a deterministic canonical claim key string separating identity from applicability.
Two repos with the same path, different revisions, different environments, or different attempts
produce distinct keys when those qualifiers are supplied."
  (unless (and (stringp subject) (plusp (length subject))
               (stringp predicate) (plusp (length predicate))
               (not (null object)))
    (contract-fail :invalid "Claim key requires non-empty subject, predicate, and object."))
  (let* ((pred-iri (if (position #\: predicate) (expand-term predicate) predicate))
         (subj-iri (if (or (full-iri-p subject) (position #\: subject))
                       (expand-term subject)
                       (if (or repo project)
                           (format nil "urn:cl-ag:entity:~a:~a" (or repo project) subject)
                           subject)))
         (obj-repr (cond
                     ((typed-literal-p object)
                      (format nil "lit:~a:~a" (getf object :datatype) (getf object :value)))
                     ((entity-ref-p object)
                      (format nil "iri:~a" (getf object :iri)))
                     ((stringp object)
                      (if (or (full-iri-p object) (position #\: object))
                          (format nil "iri:~a" (expand-term object))
                          (format nil "str:~a" object)))
                     (t (format nil "val:~a" object))))
         (table (json-object "s" subj-iri
                             "p" pred-iri
                             "o" obj-repr
                             "project" (or project "")
                             "repo" (or repo "")
                             "revision" (or revision "")
                             "environment" (or environment "")
                             "attempt" (or attempt ""))))
    (values (canonical-payload-digest table) table)))

;;; ----------------------------------------------------------------------------
;;; Dispute witness for incompatible reports on the same exact result
;;; ----------------------------------------------------------------------------

(defparameter *incompatible-earl-outcomes*
  (list (expand-term "earl:passed")
        (expand-term "earl:failed")
        (expand-term "earl:cantTell")
        (expand-term "earl:inapplicable")
        (expand-term "earl:untested"))
  "Mutually exclusive EARL outcome IRIs for one exact test result.")

(defun make-dispute-witness (claim-a claim-b &key reason)
  "Construct a deterministic dispute witness plist documenting two incompatible claims."
  (let* ((id-a (or (getf claim-a :id) (getf claim-a :claim-id) "unknown-a"))
         (id-b (or (getf claim-b :id) (getf claim-b :claim-id) "unknown-b"))
         (ordered (if (string<= id-a id-b) (list id-a id-b) (list id-b id-a)))
         (witness-id (format nil "dispute-~a"
                             (subseq (sha256-hex (format nil "~a|~a|~a"
                                                         (first ordered) (second ordered)
                                                         (or reason "outcome-conflict")))
                                     0 16))))
    (list :id witness-id
          :kind :dispute-witness
          :reason (or reason "Incompatible reports for one exact result")
          :claims ordered
          :subject (getf claim-a :subject)
          :predicate (getf claim-a :predicate)
          :revision (getf claim-a :revision)
          :environment (getf claim-a :environment)
          :values (list (getf claim-a :object) (getf claim-b :object)))))

(defun same-exact-result-p (claim-a claim-b)
  "Return T when CLAIM-A and CLAIM-B refer to the exact same subject, predicate, project, revision, and environment."
  (and (equal (getf claim-a :subject) (getf claim-b :subject))
       (equal (getf claim-a :predicate) (getf claim-b :predicate))
       (equal (getf claim-a :project) (getf claim-b :project))
       (equal (getf claim-a :revision) (getf claim-b :revision))
       (equal (getf claim-a :environment) (getf claim-b :environment))))

(defun detect-outcome-dispute (claim-a claim-b)
  "Return a dispute witness when CLAIM-A and CLAIM-B report incompatible earl:outcome values
for the exact same result, revision, and environment; otherwise NIL."
  (let ((earl-outcome (expand-term "earl:outcome")))
    (when (and (same-exact-result-p claim-a claim-b)
               (equal (getf claim-a :predicate) earl-outcome)
               (not (equal (getf claim-a :object) (getf claim-b :object)))
               (member (getf claim-a :object) *incompatible-earl-outcomes* :test #'equal)
               (member (getf claim-b :object) *incompatible-earl-outcomes* :test #'equal))
      (make-dispute-witness claim-a claim-b
                            :reason "Conflicting earl:outcome values for identical result, revision, and environment"))))

;;; ----------------------------------------------------------------------------
;;; Plan v1 validation (fields, finite positive budgets, checks, acyclic tasks)
;;; ----------------------------------------------------------------------------

(defparameter *known-plan-checks*
  '("fixture-build" "unit-tests" "self-test" "lint" "diff-check" "verify-pin")
  "Default registry of valid deterministic check names for v1 plans.")

(defun positive-finite-number-p (x)
  "Return T when X is a positive finite real number (not NaN or infinity)."
  (and (realp x)
       (not (and (floatp x) (or (sb-ext:float-nan-p x) (sb-ext:float-infinity-p x))))
       (> x 0)))

(defun validate-budget-object (budget &key (field "budget"))
  "Validate a v1 budget JSON hash-table with positive finite calls, seconds, and usd."
  (unless (hash-table-p budget)
    (contract-fail :invalid "~a must be a JSON object." field))
  (let ((calls (gethash "calls" budget))
        (seconds (gethash "seconds" budget))
        (usd (gethash "usd" budget)))
    (unless (and (integerp calls) (plusp calls))
      (contract-fail :invalid "~a.calls must be a positive integer, got ~s." field calls))
    (unless (positive-finite-number-p seconds)
      (contract-fail :invalid "~a.seconds must be a positive finite number, got ~s." field seconds))
    (unless (positive-finite-number-p usd)
      (contract-fail :invalid "~a.usd must be a positive finite number, got ~s." field usd))
    (list :calls calls
          :seconds (coerce seconds 'double-float)
          :usd (coerce usd 'double-float))))

(defun vector-of-nonempty-strings (val field &key allow-empty)
  "Validate that VAL is a JSON array (vector) of non-empty safe strings."
  (unless (and (vectorp val) (not (stringp val)))
    (contract-fail :invalid "~a must be a JSON array." field))
  (when (and (not allow-empty) (zerop (length val)))
    (contract-fail :invalid "~a must not be empty." field))
  (loop for item across val
        for idx from 0
        do (unless (and (stringp item) (plusp (length item)))
             (contract-fail :invalid "~a[~d] must be a non-empty string." field idx))
           (reject-executable-string item (format nil "~a[~d]" field idx))
        collect item))

(defun detect-task-cycle (task-deps)
  "Given an alist of (TASK-ID . REQUIRED-IDS), return a cycle path list if cyclic, else NIL."
  (let ((state (make-hash-table :test #'equal)))
    (labels ((dfs (node path)
               (let ((st (gethash node state)))
                 (cond
                   ((eq st :visiting)
                    (return-from detect-task-cycle
                      (reverse (cons node (subseq path 0 (1+ (position node path :test #'equal)))))))
                   ((eq st :visited) nil)
                   (t
                    (setf (gethash node state) :visiting)
                    (dolist (dep (cdr (assoc node task-deps :test #'equal)))
                      (dfs dep (cons node path)))
                    (setf (gethash node state) :visited)
                    nil)))))
      (dolist (entry task-deps nil)
        (unless (eq (gethash (car entry) state) :visited)
          (dfs (car entry) nil))))))

(defun validate-plan (plan-or-json &key (known-checks *known-plan-checks*))
  "Validate a v1 plan JSON string or hash-table.
Checks schema version, required fields, positive finite budgets, unique task IDs,
known check names, missing dependencies, and task DAG acyclicity.
Returns a normalized plan plist."
  (let ((obj (if (stringp plan-or-json)
                 (parse-bounded-json plan-or-json)
                 plan-or-json)))
    (unless (hash-table-p obj)
      (contract-fail :invalid "Plan must be a JSON object."))
    (let ((v (gethash "v" obj))
          (plan-id (gethash "plan" obj))
          (version (gethash "version" obj))
          (objective (gethash "objective" obj))
          (tasks (gethash "tasks" obj)))
      (unless (eql v 1)
        (contract-fail :unsupported "Unsupported plan contract version: ~s" v))
      (unless (and (stringp plan-id) (plusp (length plan-id)))
        (contract-fail :invalid "Plan requires non-empty string field \"plan\"."))
      (reject-executable-string plan-id "plan")
      (unless (and (integerp version) (plusp version))
        (contract-fail :invalid "Plan requires positive integer \"version\", got ~s." version))
      (unless (and (stringp objective) (plusp (length objective)))
        (contract-fail :invalid "Plan requires non-empty string \"objective\"."))
      (reject-executable-string objective "objective")
      (unless (and (vectorp tasks) (not (stringp tasks)) (plusp (length tasks)))
        (contract-fail :invalid "Plan requires non-empty array \"tasks\"."))
      (let ((seen-ids (make-hash-table :test #'equal))
            (task-deps nil)
            (normalized-tasks nil))
        (loop for task across tasks
              for idx from 0
              do (unless (hash-table-p task)
                   (contract-fail :invalid "tasks[~d] must be a JSON object." idx))
                 (let ((tid (gethash "id" task))
                       (goal (gethash "goal" task))
                       (requires (gethash "requires" task))
                       (inputs (gethash "inputs" task))
                       (assumptions (gethash "assumptions" task))
                       (checks (gethash "checks" task))
                       (role (gethash "role" task))
                       (budget (gethash "budget" task)))
                   (unless (and (stringp tid) (plusp (length tid)))
                     (contract-fail :invalid "tasks[~d].id must be a non-empty string." idx))
                   (reject-executable-string tid (format nil "tasks[~d].id" idx))
                   (when (gethash tid seen-ids)
                     (contract-fail :conflict "Duplicate task ID ~s in plan ~a." tid plan-id))
                   (setf (gethash tid seen-ids) t)
                   (unless (and (stringp goal) (plusp (length goal)))
                     (contract-fail :invalid "tasks[~d].goal must be a non-empty string." idx))
                   (reject-executable-string goal (format nil "tasks[~d].goal" idx))
                   (unless (and (stringp role) (plusp (length role)))
                     (contract-fail :invalid "tasks[~d].role must be a non-empty string." idx))
                   (reject-executable-string role (format nil "tasks[~d].role" idx))
                   (let ((req-list (vector-of-nonempty-strings requires (format nil "tasks[~d].requires" idx) :allow-empty t))
                         (inp-list (vector-of-nonempty-strings inputs (format nil "tasks[~d].inputs" idx) :allow-empty t))
                         (asm-list (vector-of-nonempty-strings assumptions (format nil "tasks[~d].assumptions" idx) :allow-empty t))
                         (chk-list (vector-of-nonempty-strings checks (format nil "tasks[~d].checks" idx) :allow-empty nil))
                         (norm-budget (validate-budget-object budget :field (format nil "tasks[~d].budget" idx))))
                     (dolist (chk chk-list)
                       (unless (member chk known-checks :test #'string=)
                         (contract-fail :invalid "Unknown check ~s in task ~a." chk tid)))
                     (push (cons tid req-list) task-deps)
                     (push (list :id tid
                                 :goal goal
                                 :requires req-list
                                 :inputs inp-list
                                 :assumptions asm-list
                                 :checks chk-list
                                 :role role
                                 :budget norm-budget)
                           normalized-tasks))))
        ;; Verify all dependency references exist
        (dolist (entry task-deps)
          (dolist (dep (cdr entry))
            (unless (gethash dep seen-ids)
              (contract-fail :invalid "Task ~a requires missing dependency ~s." (car entry) dep))))
        ;; Verify DAG acyclicity
        (let ((cycle (detect-task-cycle task-deps)))
          (when cycle
            (contract-fail :invalid "Task dependency cycle detected: ~{~a~^ -> ~}." cycle)))
        (list :v 1
              :plan plan-id
              :version version
              :objective objective
              :digest (canonical-payload-digest obj)
              :tasks (nreverse normalized-tasks))))))

(defun plan->json-object (plan)
  "Serialize a validated plan plist back into a v1 JSON hash-table."
  (json-object
   "v" (getf plan :v)
   "plan" (getf plan :plan)
   "version" (getf plan :version)
   "objective" (getf plan :objective)
   "tasks" (coerce
            (loop for task in (getf plan :tasks)
                  for b = (getf task :budget)
                  collect (json-object
                           "id" (getf task :id)
                           "goal" (getf task :goal)
                           "requires" (coerce (getf task :requires) 'vector)
                           "inputs" (coerce (getf task :inputs) 'vector)
                           "assumptions" (coerce (getf task :assumptions) 'vector)
                           "checks" (coerce (getf task :checks) 'vector)
                           "role" (getf task :role)
                           "budget" (json-object "calls" (getf b :calls)
                                                 "seconds" (getf b :seconds)
                                                 "usd" (getf b :usd))))
            'vector)))

(defun validate-plan-revision (previous-plan revised-plan-or-json &key reason affected-tasks
                                                                      (known-checks *known-plan-checks*))
  "Validate a plan revision against immutable PREVIOUS-PLAN.
Requires matching plan ID, strictly incremented version, non-empty reason, and valid affected task IDs."
  (let* ((prev (if (hash-table-p previous-plan) (validate-plan previous-plan :known-checks known-checks) previous-plan))
         (raw-next (if (stringp revised-plan-or-json)
                       (parse-bounded-json revised-plan-or-json)
                       revised-plan-or-json))
         (next (if (hash-table-p raw-next)
                   (validate-plan raw-next :known-checks known-checks)
                   raw-next))
         (rev-reason (or reason (and (hash-table-p raw-next) (gethash "reason" raw-next))))
         (rev-affected (or affected-tasks
                           (and (hash-table-p raw-next)
                                (let ((v (gethash "affectedTasks" raw-next)))
                                  (when (vectorp v) (coerce v 'list)))))))
    (unless (string= (getf prev :plan) (getf next :plan))
      (contract-fail :conflict "Revision plan ID ~s does not match prior plan ~s."
                     (getf next :plan) (getf prev :plan)))
    (unless (= (getf next :version) (1+ (getf prev :version)))
      (contract-fail :conflict "Plan revision must increment version from ~d to ~d, got ~d."
                     (getf prev :version) (1+ (getf prev :version)) (getf next :version)))
    (unless (and (stringp rev-reason) (plusp (length rev-reason)))
      (contract-fail :invalid "Plan revision requires a non-empty reason."))
    (reject-executable-string rev-reason "revision reason")
    (unless (and (listp rev-affected) (plusp (length rev-affected)))
      (contract-fail :invalid "Plan revision must name affected task IDs."))
    (let ((valid-ids (union (mapcar (lambda (tk) (getf tk :id)) (getf prev :tasks))
                            (mapcar (lambda (tk) (getf tk :id)) (getf next :tasks))
                            :test #'string=)))
      (dolist (tid rev-affected)
        (unless (member tid valid-ids :test #'string=)
          (contract-fail :invalid "Revision references unknown affected task ID ~s." tid))))
    (append next (list :parent-version (getf prev :version)
                       :reason rev-reason
                       :affected-tasks rev-affected))))

;;; ----------------------------------------------------------------------------
;;; Observation v1 validation & trust-label rejection
;;; ----------------------------------------------------------------------------

(defparameter *forbidden-caller-trust-fields*
  '("actor" "project" "visibility" "origin" "evidence_origin" "evidenceOrigin"
    "trust" "trust_label" "trustLabel" "standing" "disclosure" "disclosure_scope")
  "Fields that the service derives from connection/adapter and rejects from untrusted callers.")

(defparameter *iso8601-utc-scanner*
  (re:create-scanner "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2})$")
  "Scanner validating ISO-8601 timestamp strings.")

(defun validate-observation (obs-or-json &key project repo-id (extra-namespaces nil))
  "Validate a v1 observe request JSON string or hash-table.
Rejects caller-supplied trust labels, expands vocabulary predicates/objects, and returns
a normalized observation plist including canonical payload digest."
  (let ((obj (if (stringp obs-or-json)
                 (parse-bounded-json obs-or-json)
                 obs-or-json)))
    (unless (hash-table-p obj)
      (contract-fail :invalid "Observation request must be a JSON object."))
    (unless (eql (gethash "v" obj) 1)
      (contract-fail :unsupported "Unsupported observation contract version: ~s" (gethash "v" obj)))
    (unless (equal (gethash "op" obj) "observe")
      (contract-fail :invalid "Observation op must be \"observe\", got ~s." (gethash "op" obj)))
    (let ((req-id (gethash "request" obj))
          (data (gethash "data" obj)))
      (unless (and (stringp req-id) (plusp (length req-id)))
        (contract-fail :invalid "Observation requires non-empty string \"request\"."))
      (reject-executable-string req-id "request")
      (unless (hash-table-p data)
        (contract-fail :invalid "Observation requires object \"data\"."))
      ;; Reject caller-supplied trust labels on both envelope and data
      (dolist (field *forbidden-caller-trust-fields*)
        (when (or (nth-value 1 (gethash field obj))
                  (nth-value 1 (gethash field data)))
          (contract-fail :invalid "Caller-supplied trust/provenance label ~s is forbidden." field)))
      (let ((attempt (gethash "attempt" data))
            (subject (gethash "subject" data))
            (predicate (gethash "predicate" data))
            (raw-object (gethash "object" data))
            (source (gethash "source" data))
            (revision (gethash "revision" data))
            (environment (gethash "environment" data))
            (at (gethash "at" data)))
        (dolist (pair (list (cons "attempt" attempt)
                            (cons "subject" subject)
                            (cons "predicate" predicate)
                            (cons "source" source)
                            (cons "revision" revision)
                            (cons "environment" environment)
                            (cons "at" at)))
          (unless (and (stringp (cdr pair)) (plusp (length (cdr pair))))
            (contract-fail :invalid "Observation data.~a must be a non-empty string." (car pair)))
          (reject-executable-string (cdr pair) (format nil "data.~a" (car pair))))
        (unless (re:scan *iso8601-utc-scanner* at)
          (contract-fail :invalid "Observation data.at must be an ISO-8601 timestamp, got ~s." at))
        (unless (nth-value 1 (gethash "object" data))
          (contract-fail :invalid "Observation data.object is required."))
        (let* ((pred-iri (expand-term predicate :extra-namespaces extra-namespaces))
               (subj-ref (parse-rdf-term subject :project project :repo-id repo-id))
               (obj-term (parse-rdf-term raw-object :project project :repo-id repo-id))
               (obj-val (if (entity-ref-p obj-term) (getf obj-term :iri) obj-term))
               (claim-key (normalize-claim-key :subject (getf subj-ref :iri)
                                               :predicate pred-iri
                                               :object obj-term
                                               :project project
                                               :repo repo-id
                                               :revision revision
                                               :environment environment
                                               :attempt attempt)))
          (list :v 1
                :op "observe"
                :request req-id
                :digest (canonical-payload-digest data)
                :claim-key claim-key
                :attempt attempt
                :subject (getf subj-ref :iri)
                :subject-raw subject
                :predicate pred-iri
                :predicate-compact (compact-term pred-iri :extra-namespaces extra-namespaces)
                :object obj-val
                :object-term obj-term
                :source source
                :revision revision
                :environment environment
                :at at))))))

(defun observation->json-object (obs &key (compact t))
  "Serialize a validated observation plist back into a v1 JSON hash-table."
  (json-object
   "v" 1
   "op" "observe"
   "request" (getf obs :request)
   "data" (json-object
           "attempt" (getf obs :attempt)
           "subject" (or (getf obs :subject-raw) (getf obs :subject))
           "predicate" (if compact
                           (or (getf obs :predicate-compact) (compact-term (getf obs :predicate)))
                           (getf obs :predicate))
           "object" (serialize-rdf-term (getf obs :object-term) :compact compact)
           "source" (getf obs :source)
           "revision" (getf obs :revision)
           "environment" (getf obs :environment)
           "at" (getf obs :at))))

;;; ----------------------------------------------------------------------------
;;; Compact Rule v1 validation (finite, function-free, positive, range-restricted)
;;; ----------------------------------------------------------------------------

(defparameter *rule-var-scanner*
  (re:create-scanner "^\\?[a-zA-Z][a-zA-Z0-9_-]*$")
  "Scanner matching safe logic variable names in compact v1 rules.")

(defun rule-variable-p (term)
  "Return T when TERM is a valid rule logic variable string (e.g. \"?x\")."
  (and (stringp term) (not (null (re:scan *rule-var-scanner* term)))))

(defun validate-rule-atom (atom field-name &key (extra-namespaces nil))
  "Validate one positive function-free rule atom [predicate, arg1, arg2] (or unary [predicate, arg1])."
  (unless (and (vectorp atom) (not (stringp atom)) (<= 2 (length atom) 3))
    (contract-fail :invalid "~a must be a 2- or 3-element array [pred, subj(, obj)]." field-name))
  (let ((pred (aref atom 0))
        (args (loop for i from 1 below (length atom) collect (aref atom i))))
    (unless (and (stringp pred) (plusp (length pred)))
      (contract-fail :invalid "~a predicate must be a non-empty string." field-name))
    (when (member pred '("not" "naf" "\\+" "neg" "eval" "lisp" "call") :test #'string-equal)
      (contract-fail :invalid "Negation or executable predicate ~s is forbidden in v1 rules." pred))
    (let ((pred-iri (expand-term pred :extra-namespaces extra-namespaces))
          (vars nil)
          (norm-args nil))
      (dolist (arg args)
        (unless (and (stringp arg) (plusp (length arg)))
          (contract-fail :invalid "~a arguments must be flat non-empty strings (function-free)." field-name))
        (reject-executable-string arg field-name)
        (cond
          ((rule-variable-p arg)
           (push arg vars)
           (push (list :var arg) norm-args))
          ((char= (char arg 0) #\?)
           (contract-fail :invalid "Malformed variable name ~s in ~a." arg field-name))
          (t
           (push (list :const (if (or (full-iri-p arg) (position #\: arg))
                                  (expand-term arg :extra-namespaces extra-namespaces)
                                  arg))
                 norm-args))))
      (values (list :predicate pred-iri
                    :predicate-compact (compact-term pred-iri :extra-namespaces extra-namespaces)
                    :args (nreverse norm-args))
              (nreverse vars)))))

(defun validate-observation-sexp (obs-plist &key project repo-id (extra-namespaces nil))
  "Validate a pure S-expression v1 observation plist (:v 1 :op :observe :request ... :data (...)).
Rejects caller-supplied trust labels, expands vocabulary IRIs, and returns a normalized plist."
  (unless (and (listp obs-plist) (keyword-plist-p obs-plist))
    (contract-fail :invalid "Observation request must be a keyword plist S-expression."))
  (unless (eql (getf obs-plist :v) 1)
    (contract-fail :unsupported "Unsupported observation contract version: ~s" (getf obs-plist :v)))
  (let ((op (getf obs-plist :op)))
    (unless (or (eq op :observe) (equal op "observe"))
      (contract-fail :invalid "Observation op must be :observe, got ~s." op)))
  (let ((req-id (getf obs-plist :request))
        (data (getf obs-plist :data)))
    (unless (and (stringp req-id) (plusp (length req-id)))
      (contract-fail :invalid "Observation requires non-empty string :request."))
    (reject-executable-string req-id "request")
    (unless (and (listp data) (keyword-plist-p data))
      (contract-fail :invalid "Observation requires keyword plist :data."))
    (dolist (kw '(:actor :project :visibility :origin :standing))
      (when (or (member kw obs-plist) (member kw data))
        (contract-fail :invalid "Caller-supplied trust/provenance label ~s is forbidden." kw)))
    (let ((attempt (getf data :attempt))
          (subject (getf data :subject))
          (predicate (getf data :predicate))
          (raw-object (getf data :object))
          (source (getf data :source))
          (revision (getf data :revision))
          (environment (getf data :environment))
          (at (getf data :at)))
      (dolist (pair (list (cons "attempt" attempt)
                          (cons "subject" subject)
                          (cons "predicate" predicate)
                          (cons "source" source)
                          (cons "revision" revision)
                          (cons "environment" environment)
                          (cons "at" at)))
        (unless (and (stringp (cdr pair)) (plusp (length (cdr pair))))
          (contract-fail :invalid "Observation data.~a must be a non-empty string." (car pair)))
        (reject-executable-string (cdr pair) (format nil "data.~a" (car pair))))
      (unless (re:scan *iso8601-utc-scanner* at)
        (contract-fail :invalid "Observation data.at must be an ISO-8601 timestamp, got ~s." at))
      (unless (member :object data)
        (contract-fail :invalid "Observation data.object is required."))
      (let* ((pred-iri (expand-term predicate :extra-namespaces extra-namespaces))
             (subj-ref (parse-rdf-term subject :project project :repo-id repo-id))
             (obj-term (parse-rdf-term raw-object :project project :repo-id repo-id))
             (obj-val (if (entity-ref-p obj-term) (getf obj-term :iri) obj-term))
             (claim-key (normalize-claim-key :subject (getf subj-ref :iri)
                                             :predicate pred-iri
                                             :object obj-term
                                             :project project
                                             :repo repo-id
                                             :revision revision
                                             :environment environment
                                             :attempt attempt)))
        (list :v 1
              :op :observe
              :request req-id
              :digest (canonical-sexp-digest data)
              :claim-key claim-key
              :attempt attempt
              :subject (getf subj-ref :iri)
              :subject-raw subject
              :predicate pred-iri
              :predicate-compact (compact-term pred-iri :extra-namespaces extra-namespaces)
              :object obj-val
              :object-term obj-term
              :source source
              :revision revision
              :environment environment
              :at at)))))

(defun validate-rule-atom-sexp (atom field-name &key (extra-namespaces nil))
  "Validate one positive function-free rule atom list (pred arg1 [arg2]) or vector."
  (let ((seq (cond ((and (vectorp atom) (not (stringp atom))) (coerce atom 'list))
                   ((listp atom) atom)
                   (t (contract-fail :invalid "~a must be a 2- or 3-element list (pred subj [obj])." field-name)))))
    (unless (<= 2 (length seq) 3)
      (contract-fail :invalid "~a must have 2 or 3 elements." field-name))
    (let ((pred (first seq))
          (args (rest seq)))
      (unless (and (stringp pred) (plusp (length pred)))
        (contract-fail :invalid "~a predicate must be a non-empty string." field-name))
      (when (member pred '("not" "naf" "\\+" "neg" "eval" "lisp" "call") :test #'string-equal)
        (contract-fail :invalid "Negation or executable predicate ~s is forbidden in v1 rules." pred))
      (let ((pred-iri (expand-term pred :extra-namespaces extra-namespaces))
            (vars nil)
            (norm-args nil))
        (dolist (arg args)
          (unless (and (stringp arg) (plusp (length arg)))
            (contract-fail :invalid "~a arguments must be flat non-empty strings (function-free)." field-name))
          (reject-executable-string arg field-name)
          (cond
            ((rule-variable-p arg)
             (push arg vars)
             (push (list :var arg) norm-args))
            ((char= (char arg 0) #\?)
             (contract-fail :invalid "Malformed variable name ~s in ~a." arg field-name))
            (t
             (push (list :const (if (or (full-iri-p arg) (position #\: arg))
                                    (expand-term arg :extra-namespaces extra-namespaces)
                                    arg))
                   norm-args))))
        (values (list :predicate pred-iri
                      :predicate-compact (compact-term pred-iri :extra-namespaces extra-namespaces)
                      :args (nreverse norm-args))
                (nreverse vars))))))

(defun validate-rule-sexp (rule-plist &key (extra-namespaces nil))
  "Validate a pure S-expression compact rule plist (:id ... :version ... :head (...) :body ((...) ...))."
  (unless (and (listp rule-plist) (keyword-plist-p rule-plist))
    (contract-fail :invalid "Rule must be a keyword plist S-expression."))
  (let ((id (getf rule-plist :id))
        (version (getf rule-plist :version))
        (head (getf rule-plist :head))
        (body (getf rule-plist :body)))
    (unless (and (stringp id) (plusp (length id)))
      (contract-fail :invalid "Rule requires non-empty string :id."))
    (reject-executable-string id "rule.id")
    (unless (and (integerp version) (plusp version))
      (contract-fail :invalid "Rule requires positive integer :version."))
    (unless (and (listp body) (plusp (length body)))
      (contract-fail :invalid "Rule requires non-empty list :body."))
    (when (> (length body) 16)
      (contract-fail :limit "Rule body exceeds maximum of 16 premises."))
    (multiple-value-bind (norm-head head-vars)
        (validate-rule-atom-sexp head "rule.head" :extra-namespaces extra-namespaces)
      (let ((body-atoms nil)
            (body-vars nil))
        (loop for atom in body
              for idx from 0
              do (multiple-value-bind (norm-atom vars)
                     (validate-rule-atom-sexp atom (format nil "rule.body[~d]" idx)
                                              :extra-namespaces extra-namespaces)
                   (push norm-atom body-atoms)
                   (setf body-vars (append body-vars vars))))
        (dolist (hv head-vars)
          (unless (member hv body-vars :test #'string=)
            (contract-fail :invalid "Rule ~a violates range-restriction: head variable ~a not in body."
                           id hv)))
        (list :id id
              :version version
              :head norm-head
              :body (nreverse body-atoms)
              :head-vars (remove-duplicates head-vars :test #'string=)
              :body-vars (remove-duplicates body-vars :test #'string=)
              :digest (canonical-sexp-digest rule-plist))))))

(defun validate-rule-fixture (rule-or-json &key (extra-namespaces nil))
  "Validate a compact rule from a pure S-expression plist OR external v1 JSON string/hash-table.
Enforces finite, function-free, positive, range-restricted Datalog fragment."
  (when (and (listp rule-or-json) (keyword-plist-p rule-or-json))
    (return-from validate-rule-fixture
      (validate-rule-sexp rule-or-json :extra-namespaces extra-namespaces)))
  (let ((obj (if (stringp rule-or-json)
                 (parse-bounded-json rule-or-json)
                 rule-or-json)))
    (unless (hash-table-p obj)
      (contract-fail :invalid "Rule must be a JSON object."))
    (let ((id (gethash "id" obj))
          (version (gethash "version" obj))
          (head (gethash "head" obj))
          (body (gethash "body" obj)))
      (unless (and (stringp id) (plusp (length id)))
        (contract-fail :invalid "Rule requires non-empty string \"id\"."))
      (reject-executable-string id "rule.id")
      (unless (and (integerp version) (plusp version))
        (contract-fail :invalid "Rule requires positive integer \"version\"."))
      (unless (and (vectorp body) (not (stringp body)) (plusp (length body)))
        (contract-fail :invalid "Rule requires non-empty array \"body\"."))
      (when (> (length body) 16)
        (contract-fail :limit "Rule body exceeds maximum of 16 premises."))
      (multiple-value-bind (norm-head head-vars)
          (validate-rule-atom head "rule.head" :extra-namespaces extra-namespaces)
        (let ((body-atoms nil)
              (body-vars nil))
          (loop for atom across body
                for idx from 0
                do (multiple-value-bind (norm-atom vars)
                       (validate-rule-atom atom (format nil "rule.body[~d]" idx)
                                           :extra-namespaces extra-namespaces)
                     (push norm-atom body-atoms)
                     (setf body-vars (append body-vars vars))))
          ;; Range restriction: every head variable must occur in body
          (dolist (hv head-vars)
            (unless (member hv body-vars :test #'string=)
              (contract-fail :invalid "Rule ~a violates range-restriction: head variable ~a not in body."
                             id hv)))
          (list :id id
                :version version
                :head norm-head
                :body (nreverse body-atoms)
                :head-vars (remove-duplicates head-vars :test #'string=)
                :body-vars (remove-duplicates body-vars :test #'string=)
                :digest (canonical-payload-digest obj)))))))

(defun rule-fixture->json-object (rule &key (compact t))
  "Serialize a validated compact rule plist back into a v1 JSON hash-table."
  (flet ((atom->vec (a)
           (coerce (cons (if compact (getf a :predicate-compact) (getf a :predicate))
                         (mapcar (lambda (arg)
                                   (if (eq (first arg) :var)
                                       (second arg)
                                       (if compact (compact-term (second arg)) (second arg))))
                                 (getf a :args)))
                   'vector)))
    (json-object
     "id" (getf rule :id)
     "version" (getf rule :version)
     "head" (atom->vec (getf rule :head))
     "body" (coerce (mapcar #'atom->vec (getf rule :body)) 'vector))))
