;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket B: Role selection, bounded run/attempt budgets & pure control decisions
;;; ============================================================================

(define-condition role-resolution-error (cl-ag-error)
  ((role :initarg :role :initform nil :reader role-error-role)
   (reason :initarg :reason :initform :invalid :reader role-error-reason))
  (:documentation "Signaled when an assigned role cannot be resolved strictly against the operator map and catalog."))

(defvar *operator-role-map* nil
  "Site-local alist/hash-table mapping role names (e.g. \"architect\", \"implementer\", \"reviewer\")
to plists (:model :effort :caps :provider :strict-cost-p :backend-factory).")

(defvar *budget-clock-fn*
  (lambda () (/ (coerce (get-internal-real-time) 'double-float)
                (coerce internal-time-units-per-second 'double-float)))
  "Monotonic clock function returning current time in seconds as a double-float. Replaceable for tests.")

(defvar *active-attempt-budget* nil
  "Dynamically bound ATTEMPT-BUDGET active during an assigned INVOKE call, or NIL for ordinary sessions.")

(defun budget-now ()
  "Return the current timestamp in seconds from *BUDGET-CLOCK-FN*."
  (coerce (funcall *budget-clock-fn*) 'double-float))

;;; ----------------------------------------------------------------------------
;;; Role resolution
;;; ----------------------------------------------------------------------------

(defun lookup-role-entry (role operator-role-map)
  "Look up ROLE string in OPERATOR-ROLE-MAP (hash-table or alist), returning its plist or NIL."
  (cond
    ((hash-table-p operator-role-map)
     (gethash role operator-role-map))
    ((listp operator-role-map)
     (cdr (assoc role operator-role-map :test #'string=)))
    (t nil)))

(defun find-catalog-model (model-id catalog)
  "Find MODEL-ID in CATALOG (list of model spec plists as returned by LOAD-MODEL-SPECS)."
  (find model-id catalog :key (lambda (spec) (getf spec :id)) :test #'string=))

(defun model-cost-complete-p (cost-rates)
  "Return T when COST-RATES carries finite non-negative numeric :input and :output per-million prices."
  (and (listp cost-rates)
       (realp (getf cost-rates :input))
       (>= (getf cost-rates :input) 0)
       (realp (getf cost-rates :output))
       (>= (getf cost-rates :output) 0)))

(defun defensible-cost-bound-p (model-spec)
  "Return T when MODEL-SPEC supports a defensible hard cost bound per call:
both known input/output prices AND a positive finite output token cap (:max-tokens).
Note: Providers without a hard server-enforced max_output_tokens limit only provide a
spend *estimate* until reconciled against actual usage; strict-cost jobs require both
prices and an explicit positive max-tokens bound."
  (and (listp model-spec)
       (model-cost-complete-p (getf model-spec :cost))
       (integerp (getf model-spec :max-tokens))
       (plusp (getf model-spec :max-tokens))
       (integerp (getf model-spec :context-window))
       (plusp (getf model-spec :context-window))))

(defun estimate-call-cost-bound-usd (model-spec &key (input-tokens 0) max-output-tokens)
  "Compute a conservative worst-case USD reservation estimate for one model call using MODEL-SPEC.
Returns (VALUES BOUND-USD HARD-BOUND-P) where HARD-BOUND-P is T when the model spec carries
complete prices and a positive output token limit."
  (let* ((cost (and model-spec (getf model-spec :cost)))
         (max-out (or max-output-tokens (and model-spec (getf model-spec :max-tokens))))
         (hard-p (and (model-cost-complete-p cost)
                      (integerp max-out) (plusp max-out))))
    (if (model-cost-complete-p cost)
        (let* ((in-rate (coerce (getf cost :input) 'double-float))
               (out-rate (coerce (getf cost :output) 'double-float))
               (bounded-in (max 0 (if (integerp input-tokens) input-tokens 0)))
               (bounded-out (if (and (integerp max-out) (plusp max-out)) max-out 4096)))
          (values (/ (+ (* bounded-in in-rate) (* bounded-out out-rate)) 1000000.0d0)
                  hard-p))
        (values nil nil))))

(defun resolve-role (role operator-role-map &optional (model-catalog (load-model-specs)))
  "Resolve assigned ROLE against OPERATOR-ROLE-MAP and MODEL-CATALOG.
Returns a plist (:role :model :provider :effort :caps :cost :max-tokens :context-window
:strict-cost-p :hard-bound-p :backend-factory).
For NIL ROLE (ordinary interactive session), returns NIL so the session keeps its own model.
For assigned work, strictly rejects missing routes, unknown models, provider mismatches,
unsupported effort levels, and missing prices when a USD cap or strict-cost mode is required."
  (when (null role)
    (return-from resolve-role nil))
  (unless (and (stringp role) (plusp (length role)))
    (error 'role-resolution-error :role role :reason :invalid
           :format-control "Role must be a non-empty string, got ~s."
           :format-arguments (list role)))
  (let ((route (lookup-role-entry role operator-role-map)))
    (unless route
      (error 'role-resolution-error :role role :reason :missing-route
             :format-control "No operator route configured for role ~s."
             :format-arguments (list role)))
    (let* ((model-id (getf route :model))
           (effort (or (getf route :effort) "medium"))
           (caps (getf route :caps))
           (expected-provider (getf route :provider))
           (strict-cost-p (not (null (getf route :strict-cost-p))))
           (spec (and (stringp model-id) (find-catalog-model model-id model-catalog))))
      (unless spec
        (error 'role-resolution-error :role role :reason :unknown-model
               :format-control "Model ~s for role ~s is not in the model catalog."
               :format-arguments (list model-id role)))
      (let ((provider (or *gateway-name* (getf spec :provider)))
            (reasoning-p (not (null (getf spec :reasoning))))
            (cost (getf spec :cost)))
        (unless (and (stringp provider) (plusp (length provider)))
          (error 'role-resolution-error :role role :reason :missing-provider
                 :format-control "Model ~s for role ~s has no configured provider."
                 :format-arguments (list model-id role)))
        (when (and expected-provider (not (string= expected-provider provider)))
          (error 'role-resolution-error :role role :reason :provider-mismatch
                 :format-control "Role ~s expects provider ~s, but model ~s resolves to ~s (refusing provider change)."
                 :format-arguments (list role expected-provider model-id provider)))
        (unless (valid-reasoning-effort-p effort)
          (error 'role-resolution-error :role role :reason :unsupported-effort
                 :format-control "Unsupported reasoning effort ~s for role ~s."
                 :format-arguments (list effort role)))
        (when (and (not reasoning-p) (not (string-equal effort "off")))
          (error 'role-resolution-error :role role :reason :unsupported-effort
                 :format-control "Model ~s for role ~s does not support reasoning effort ~s."
                 :format-arguments (list model-id role effort)))
        (let ((requires-price-p (or strict-cost-p
                                    (and (listp caps) (realp (getf caps :usd))))))
          (when (and requires-price-p (not (model-cost-complete-p cost)))
            (error 'role-resolution-error :role role :reason :unknown-price
                   :format-control "Model ~s for role ~s lacks required pricing in catalog."
                   :format-arguments (list model-id role)))
          (when (and strict-cost-p (not (defensible-cost-bound-p spec)))
            (error 'role-resolution-error :role role :reason :no-hard-cost-bound
                   :format-control "Strict-cost role ~s on model ~s lacks a defensible hard output token/price bound."
                   :format-arguments (list role model-id))))
        (list :role role
              :model model-id
              :provider provider
              :effort (string-downcase effort)
              :caps caps
              :cost cost
              :max-tokens (getf spec :max-tokens)
              :context-window (or (getf spec :context-window) 200000)
              :strict-cost-p strict-cost-p
              :hard-bound-p (defensible-cost-bound-p spec)
              :backend-factory (getf route :backend-factory)
              :model-spec spec)))))

(defun make-role-backend (resolved-role &key prompt-cache-key)
  "Instantiate the LLM backend for RESOLVED-ROLE using its configured factory or MAKE-MODEL-BACKEND."
  (when resolved-role
    (let ((factory (getf resolved-role :backend-factory)))
      (if factory
          (funcall factory resolved-role :prompt-cache-key prompt-cache-key)
          (make-model-backend (getf resolved-role :model)
                              :prompt-cache-key prompt-cache-key
                              :reasoning-effort (effective-reasoning-effort
                                                 (getf resolved-role :model)
                                                 (getf resolved-role :effort)))))))

;;; ----------------------------------------------------------------------------
;;; Shared run budget and per-attempt counters
;;; ----------------------------------------------------------------------------

(defstruct (budget-reservation (:conc-name reservation-))
  "One atomic call + cost reservation drawn against an attempt and its shared run budget."
  (id "" :type string)
  (attempt-id "" :type string)
  (kind :llm :type keyword)
  (calls 1 :type integer)
  (reserved-usd 0.0d0 :type double-float)
  (actual-usd nil)
  (status :reserved :type keyword) ; :reserved | :reconciled | :unknown
  (created-at 0.0d0 :type double-float))

(defstruct (run-budget (:conc-name run-budget-))
  "Shared run-level cap across one or more attempts. Fresh sessions cannot reset a parent run cap."
  (id "" :type string)
  (lock (bt:make-lock "cl-ag-run-budget"))
  (max-calls nil)
  (max-usd nil)
  (deadline nil) ; absolute seconds from BUDGET-NOW, or NIL
  (strict-cost-p nil :type boolean)
  (calls-used 0 :type integer)
  (calls-reserved 0 :type integer)
  (usd-used 0.0d0 :type double-float)
  (usd-reserved 0.0d0 :type double-float)
  (unknown-outcomes 0 :type integer)
  (seq 0 :type integer)
  (durable-reserve-fn nil)
  (durable-reconcile-fn nil))

(defstruct (attempt-budget (:conc-name attempt-budget-))
  "Per-attempt counters and caps bound to a parent RUN-BUDGET."
  (id "" :type string)
  (run-budget nil)
  (role-spec nil)
  (max-calls nil)
  (max-usd nil)
  (deadline nil)
  (strict-cost-p nil :type boolean)
  (calls-used 0 :type integer)
  (calls-reserved 0 :type integer)
  (retries 0 :type integer)
  (compactions 0 :type integer)
  (input-tokens 0 :type integer)
  (output-tokens 0 :type integer)
  (cached-tokens 0 :type integer)
  (usd-used 0.0d0 :type double-float)
  (usd-reserved 0.0d0 :type double-float)
  (unknown-outcomes 0 :type integer)
  (cancel-flag nil)
  (clarification-reason nil)
  (reservations (make-hash-table :test #'equal)))

(defun make-shared-run-budget (&key (id "run-1") max-calls max-usd seconds strict-cost-p
                                    durable-reserve-fn durable-reconcile-fn)
  "Create a RUN-BUDGET with optional MAX-CALLS, MAX-USD, SECONDS from BUDGET-NOW, and STRICT-COST-P."
  (make-run-budget
   :id id
   :max-calls max-calls
   :max-usd (when max-usd (coerce max-usd 'double-float))
   :deadline (when seconds (+ (budget-now) (coerce seconds 'double-float)))
   :strict-cost-p (not (null strict-cost-p))
   :durable-reserve-fn durable-reserve-fn
   :durable-reconcile-fn durable-reconcile-fn))

(defun make-attempt-budget-for-run (run-budget &key (id "attempt-1") role-spec max-calls max-usd
                                                    seconds strict-cost-p cancel-flag)
  "Create an ATTEMPT-BUDGET subordinate to RUN-BUDGET.
Child caps can tighten, never loosen or reset, the parent RUN-BUDGET."
  (let* ((caps (and role-spec (getf role-spec :caps)))
         (eff-calls (or max-calls (and caps (getf caps :calls))))
         (eff-usd (or max-usd (and caps (getf caps :usd))))
         (eff-sec (or seconds (and caps (getf caps :seconds))))
         (att-deadline (when eff-sec (+ (budget-now) (coerce eff-sec 'double-float))))
         (parent-deadline (and run-budget (run-budget-deadline run-budget)))
         (bounded-deadline (cond ((and att-deadline parent-deadline) (min att-deadline parent-deadline))
                                 (att-deadline att-deadline)
                                 (t parent-deadline))))
    (make-attempt-budget
     :id id
     :run-budget run-budget
     :role-spec role-spec
     :max-calls eff-calls
     :max-usd (when eff-usd (coerce eff-usd 'double-float))
     :deadline bounded-deadline
     :strict-cost-p (or (not (null strict-cost-p))
                        (and role-spec (not (null (getf role-spec :strict-cost-p))))
                        (and run-budget (run-budget-strict-cost-p run-budget)))
     :cancel-flag cancel-flag)))

(defun budget-cancelled-p (attempt)
  "Return T when ATTEMPT's cancellation flag or *CANCEL-FLAG* is set."
  (or (cancelled-p)
      (and attempt (consp (attempt-budget-cancel-flag attempt))
           (not (null (car (attempt-budget-cancel-flag attempt)))))))

(defun budget-remaining-seconds (attempt &optional (now (budget-now)))
  "Return remaining seconds until the tightest deadline on ATTEMPT or its parent RUN-BUDGET, or NIL if unbounded."
  (let* ((d1 (and attempt (attempt-budget-deadline attempt)))
         (d2 (and attempt (attempt-budget-run-budget attempt)
                  (run-budget-deadline (attempt-budget-run-budget attempt))))
         (tightest (cond ((and d1 d2) (min d1 d2))
                         (d1 d1)
                         (t d2))))
    (when tightest
      (- tightest now))))

;;; ----------------------------------------------------------------------------
;;; Pure decision function
;;; ----------------------------------------------------------------------------

(defun decide-budget-action (attempt &key (now (budget-now)) (needed-calls 1) (needed-usd 0.0d0))
  "Pure decision function over ATTEMPT's current state, its parent RUN-BUDGET, and NOW.
Returns (VALUES DECISION REASON DETAILS) where DECISION is one of:
  :CANCELLED            - cancellation flag set
  :NEEDS-CLARIFICATION  - open ambiguity/escalation flagged on attempt
  :EXHAUSTED            - deadline, call cap, or USD cap would be exceeded
  :CONTINUE             - permitted to proceed."
  (when (budget-cancelled-p attempt)
    (return-from decide-budget-action
      (values :cancelled :cancelled (list :attempt (attempt-budget-id attempt)))))
  (when (attempt-budget-clarification-reason attempt)
    (return-from decide-budget-action
      (values :needs-clarification :clarification-required
              (list :reason (attempt-budget-clarification-reason attempt)))))
  (let ((remaining (budget-remaining-seconds attempt now)))
    (when (and remaining (<= remaining 0.0d0))
      (return-from decide-budget-action
        (values :exhausted :deadline-exceeded (list :remaining-seconds remaining)))))
  (let ((run (attempt-budget-run-budget attempt))
        (usd-req (coerce needed-usd 'double-float)))
    ;; Check per-attempt caps
    (when (and (attempt-budget-max-calls attempt)
               (> (+ (attempt-budget-calls-used attempt)
                     (attempt-budget-calls-reserved attempt)
                     needed-calls)
                  (attempt-budget-max-calls attempt)))
      (return-from decide-budget-action
        (values :exhausted :attempt-call-limit
                (list :used (attempt-budget-calls-used attempt)
                      :reserved (attempt-budget-calls-reserved attempt)
                      :max (attempt-budget-max-calls attempt)))))
    (when (and (attempt-budget-max-usd attempt)
               (> (+ (attempt-budget-usd-used attempt)
                     (attempt-budget-usd-reserved attempt)
                     usd-req)
                  (+ (attempt-budget-max-usd attempt) 1.0d-12)))
      (return-from decide-budget-action
        (values :exhausted :attempt-usd-limit
                (list :used (attempt-budget-usd-used attempt)
                      :reserved (attempt-budget-usd-reserved attempt)
                      :needed usd-req
                      :max (attempt-budget-max-usd attempt)))))
    ;; Check shared parent run caps
    (when run
      (when (and (run-budget-max-calls run)
                 (> (+ (run-budget-calls-used run)
                       (run-budget-calls-reserved run)
                       needed-calls)
                    (run-budget-max-calls run)))
        (return-from decide-budget-action
          (values :exhausted :run-call-limit
                  (list :used (run-budget-calls-used run)
                        :reserved (run-budget-calls-reserved run)
                        :max (run-budget-max-calls run)))))
      (when (and (run-budget-max-usd run)
                 (> (+ (run-budget-usd-used run)
                       (run-budget-usd-reserved run)
                       usd-req)
                    (+ (run-budget-max-usd run) 1.0d-12)))
        (return-from decide-budget-action
          (values :exhausted :run-usd-limit
                  (list :used (run-budget-usd-used run)
                        :reserved (run-budget-usd-reserved run)
                        :needed usd-req
                        :max (run-budget-max-usd run))))))
    (values :continue :ok
            (list :remaining-seconds (budget-remaining-seconds attempt now)))))

;;; ----------------------------------------------------------------------------
;;; Atomic reservation and usage reconciliation
;;; ----------------------------------------------------------------------------

(defun reserve-budget (attempt &key (kind :llm) (calls 1) (input-tokens 0) max-output-tokens
                                    estimated-usd)
  "Atomically check caps and reserve CALLS and bounded USD against ATTEMPT and its parent RUN-BUDGET.
Returns (VALUES RESERVATION DECISION REASON DETAILS).
On failure, RESERVATION is NIL and DECISION is :EXHAUSTED, :CANCELLED, or :NEEDS-CLARIFICATION.
Signals ROLE-RESOLUTION-ERROR if strict-cost mode is active without a defensible cost bound."
  (let* ((run (attempt-budget-run-budget attempt))
         (lock (if run (run-budget-lock run) (bt:make-lock "cl-ag-attempt-only")))
         (role-spec (attempt-budget-role-spec attempt))
         (model-spec (and role-spec (getf role-spec :model-spec)))
         (strict-p (attempt-budget-strict-cost-p attempt))
         (usd-cap-active-p (or (attempt-budget-max-usd attempt)
                               (and run (run-budget-max-usd run)))))
    (multiple-value-bind (computed-usd hard-bound-p)
        (if estimated-usd
            (values (coerce estimated-usd 'double-float) t)
            (estimate-call-cost-bound-usd model-spec
                                          :input-tokens input-tokens
                                          :max-output-tokens max-output-tokens))
      (when (and strict-p (not hard-bound-p))
        (error 'role-resolution-error
               :role (and role-spec (getf role-spec :role))
               :reason :no-hard-cost-bound
               :format-control "Refusing strict-cost dispatch on attempt ~a without a defensible output/price bound."
               :format-arguments (list (attempt-budget-id attempt))))
      (when (and usd-cap-active-p (null computed-usd))
        (error 'role-resolution-error
               :role (and role-spec (getf role-spec :role))
               :reason :unknown-price
               :format-control "Refusing USD-capped dispatch on attempt ~a without known model pricing."
               :format-arguments (list (attempt-budget-id attempt))))
      (let ((reserve-usd (or computed-usd 0.0d0)))
        (bt:with-lock-held (lock)
          (multiple-value-bind (decision reason details)
              (decide-budget-action attempt :now (budget-now)
                                            :needed-calls calls
                                            :needed-usd reserve-usd)
            (unless (eq decision :continue)
              (return-from reserve-budget (values nil decision reason details)))
            ;; If a durable budget store delegate is registered on RUN, commit there too
            (when (and run (run-budget-durable-reserve-fn run))
              (multiple-value-bind (ok durable-reason)
                  (funcall (run-budget-durable-reserve-fn run)
                           (run-budget-id run)
                           (attempt-budget-id attempt)
                           :kind kind :calls calls :usd reserve-usd)
                (unless ok
                  (return-from reserve-budget
                    (values nil :exhausted (or durable-reason :durable-limit) nil)))))
            (let* ((seq (if run (incf (run-budget-seq run)) 1))
                   (res-id (format nil "res-~a-~d" (attempt-budget-id attempt) seq))
                   (res (make-budget-reservation
                         :id res-id
                         :attempt-id (attempt-budget-id attempt)
                         :kind kind
                         :calls calls
                         :reserved-usd reserve-usd
                         :status :reserved
                         :created-at (budget-now))))
              (incf (attempt-budget-calls-reserved attempt) calls)
              (incf (attempt-budget-usd-reserved attempt) reserve-usd)
              (when run
                (incf (run-budget-calls-reserved run) calls)
                (incf (run-budget-usd-reserved run) reserve-usd))
              (setf (gethash res-id (attempt-budget-reservations attempt)) res)
              (values res :continue :ok details))))))))

(defun reconcile-budget (attempt reservation &key (outcome :ok) (input-tokens 0) (output-tokens 0)
                                                  (cached-tokens 0) actual-usd)
  "Reconcile RESERVATION on ATTEMPT and its parent RUN-BUDGET after dispatch completes.
OUTCOME is :OK, :FAILED-WITH-USAGE, or :UNKNOWN.
Never automatically refunds an :UNKNOWN outcome — its reserved call and USD stay committed!
For :OK or :FAILED-WITH-USAGE, actual USD is computed from ACTUAL-USD or model catalog rates
(accounting for cached tokens); if pricing is missing while USD was reserved, reserved USD is retained."
  (let* ((run (attempt-budget-run-budget attempt))
         (lock (if run (run-budget-lock run) (bt:make-lock "cl-ag-attempt-only")))
         (role-spec (attempt-budget-role-spec attempt))
         (cost-rates (and role-spec (getf role-spec :cost))))
    (bt:with-lock-held (lock)
      (unless (eq (reservation-status reservation) :reserved)
        (return-from reconcile-budget reservation))
      (let ((calls (reservation-calls reservation))
            (res-usd (reservation-reserved-usd reservation)))
        (cond
          ((eq outcome :unknown)
           ;; Unknown outcome: DO NOT refund reserved call or USD!
           (setf (reservation-status reservation) :unknown
                 (reservation-actual-usd reservation) res-usd)
           (decf (attempt-budget-calls-reserved attempt) calls)
           (incf (attempt-budget-calls-used attempt) calls)
           (decf (attempt-budget-usd-reserved attempt) res-usd)
           (incf (attempt-budget-usd-used attempt) res-usd)
           (incf (attempt-budget-unknown-outcomes attempt))
           (when run
             (decf (run-budget-calls-reserved run) calls)
             (incf (run-budget-calls-used run) calls)
             (decf (run-budget-usd-reserved run) res-usd)
             (incf (run-budget-usd-used run) res-usd)
             (incf (run-budget-unknown-outcomes run))))
          (t
           (let* ((in-tok (max 0 (or input-tokens 0)))
                  (out-tok (max 0 (or output-tokens 0)))
                  (cache-tok (min in-tok (max 0 (or cached-tokens 0))))
                  (computed-usd
                    (cond
                      ((and (realp actual-usd) (>= actual-usd 0))
                       (coerce actual-usd 'double-float))
                      ((and (model-cost-complete-p cost-rates)
                            (or (plusp in-tok) (plusp out-tok)))
                       (let* ((in-rate (coerce (getf cost-rates :input) 'double-float))
                              (out-rate (coerce (getf cost-rates :output) 'double-float))
                              (cache-rate (if (realp (getf cost-rates :cache-read))
                                              (coerce (getf cost-rates :cache-read) 'double-float)
                                              in-rate))
                              (uncached-in (- in-tok cache-tok)))
                         (/ (+ (* uncached-in in-rate)
                               (* cache-tok cache-rate)
                               (* out-tok out-rate))
                            1000000.0d0)))
                      ((and (zerop in-tok) (zerop out-tok) (eq outcome :ok))
                       ;; Missing usage on an otherwise completed call: conservatively retain reserved cost
                       res-usd)
                      (t res-usd))))
             (setf (reservation-status reservation) :reconciled
                   (reservation-actual-usd reservation) computed-usd)
             (decf (attempt-budget-calls-reserved attempt) calls)
             (incf (attempt-budget-calls-used attempt) calls)
             (decf (attempt-budget-usd-reserved attempt) res-usd)
             (incf (attempt-budget-usd-used attempt) computed-usd)
             (incf (attempt-budget-input-tokens attempt) in-tok)
             (incf (attempt-budget-output-tokens attempt) out-tok)
             (incf (attempt-budget-cached-tokens attempt) cache-tok)
             (case (reservation-kind reservation)
               (:retry (incf (attempt-budget-retries attempt)))
               (:compaction (incf (attempt-budget-compactions attempt))))
             (when run
               (decf (run-budget-calls-reserved run) calls)
               (incf (run-budget-calls-used run) calls)
               (decf (run-budget-usd-reserved run) res-usd)
               (incf (run-budget-usd-used run) computed-usd)))))
        (when (and run (run-budget-durable-reconcile-fn run))
          (funcall (run-budget-durable-reconcile-fn run)
                   (run-budget-id run)
                   (attempt-budget-id attempt)
                   (reservation-id reservation)
                   :outcome outcome
                   :usd (reservation-actual-usd reservation)))
        reservation))))

;;; ----------------------------------------------------------------------------
;;; Call-site helpers for INVOKE (provider dispatch, compaction, tool deadlines)
;;; ----------------------------------------------------------------------------

(defun enforce-budget-before-dispatch (attempt &key (kind :llm) (input-tokens 0))
  "Reserve budget on ATTEMPT before dispatching an LLM call or compaction.
Signals AGENT-ABORTED on cancellation and BUDGET-EXCEEDED on exhaustion or clarification."
  (when attempt
    (multiple-value-bind (reservation decision reason details)
        (reserve-budget attempt :kind kind :calls 1 :input-tokens input-tokens)
      (ecase decision
        (:continue reservation)
        (:cancelled
         (error 'agent-aborted :format-control "Attempt ~a cancelled."
                               :format-arguments (list (attempt-budget-id attempt))))
        (:exhausted
         (error 'budget-exceeded :format-control "Budget exhausted (~a) on attempt ~a: ~s"
                                 :format-arguments (list reason (attempt-budget-id attempt) details)))
        (:needs-clarification
         (error 'budget-exceeded :format-control "Attempt ~a needs clarification: ~s"
                                 :format-arguments (list (attempt-budget-id attempt) details)))))))

(defun budget-tool-timeout (attempt &optional (requested-timeout 60))
  "Bound REQUESTED-TIMEOUT (seconds) by ATTEMPT's remaining deadline, signalling BUDGET-EXCEEDED if expired."
  (if (null attempt)
      requested-timeout
      (let ((rem (budget-remaining-seconds attempt)))
        (cond
          ((null rem) requested-timeout)
          ((<= rem 0.0d0)
           (error 'budget-exceeded :format-control "Deadline exceeded before tool execution on attempt ~a."
                                   :format-arguments (list (attempt-budget-id attempt))))
          (t (max 1 (min requested-timeout (floor rem))))))))

(defun summarize-catalog-prices (&optional (catalog (load-model-specs)))
  "Return an alist of (MODEL-ID :input IN :output OUT :cache-read CACHE) from CATALOG for reporting."
  (loop for spec in catalog
        for cost = (getf spec :cost)
        collect (list (getf spec :id)
                      :provider (getf spec :provider)
                      :input (and cost (getf cost :input))
                      :output (and cost (getf cost :output))
                      :cache-read (and cost (getf cost :cache-read)))))
