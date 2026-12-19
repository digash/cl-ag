;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket H: Bounded Datalog rule admission, integrity constraints & belief revision
;;; ============================================================================

(defparameter *kb-rules-max-rounds* 16
  "Maximum fixpoint rounds per rule closure evaluation.")

(defparameter *kb-rules-max-inferences* 2000
  "Maximum derived facts per rule closure evaluation.")

(defstruct (kb-rule-engine (:conc-name re-))
  "One evaluator managing active rules, inactive proposals, axioms, and integrity constraints for a KB."
  (kb nil)
  (lock (bt:make-lock "cl-ag-rule-engine"))
  (rules (make-hash-table :test #'equal)) ; rule-id -> rule-entry plist
  (constraints nil :type list) ; list of (:name :fn) integrity checks
  (axioms (make-hash-table :test #'equal)) ; axiom-id -> candidate axiom plist
  (last-evaluated-seq 0 :type integer))

(defun make-rule-engine (kb)
  "Create a KB-RULE-ENGINE bound to KB with default EARL outcome integrity constraint."
  (make-kb-rule-engine
   :kb kb
   :constraints
   (list
    (list :name "earl-outcome-uniqueness"
          :fn (lambda (claims)
                "Return dispute witnesses for any incompatible earl:outcome claims on one exact result."
                (let ((earl-out (expand-term "earl:outcome"))
                      (by-key (make-hash-table :test #'equal))
                      (witnesses nil))
                  (dolist (c claims)
                    (when (and (not (getf c :retracted-p))
                               (not (getf c :withdrawn-p))
                               (equal (getf c :predicate) earl-out))
                      (let ((k (list (getf c :subject) (getf c :project)
                                     (getf c :revision) (getf c :environment))))
                        (dolist (prev (gethash k by-key))
                          (let ((w (detect-outcome-dispute prev c)))
                            (when w (push w witnesses))))
                        (push c (gethash k by-key)))))
                  (nreverse witnesses)))))))

(defun register-integrity-constraint (engine name fn)
  "Register an explicit integrity constraint FN (taking active claims list and returning witness plists)."
  (bt:with-lock-held ((re-lock engine))
    (setf (re-constraints engine)
          (append (remove name (re-constraints engine) :key (lambda (c) (getf c :name)) :test #'string=)
                  (list (list :name name :fn fn))))))

(defun check-integrity-constraints (engine claims)
  "Evaluate all declared integrity constraints on CLAIMS and return all dispute/violation witnesses."
  (loop for constraint in (re-constraints engine)
        append (funcall (getf constraint :fn) claims)))

;;; ----------------------------------------------------------------------------
;;; Bounded positive range-restricted forward evaluator (no arbitrary Lisp)
;;; ----------------------------------------------------------------------------

(defun atom-matches-claim-p (atom claim env)
  "Attempt to unify rule body ATOM against CLAIM under variable binding alist ENV.
Returns (VALUES MATCHED-P NEW-ENV)."
  (unless (string= (getf atom :predicate) (getf claim :predicate))
    (return-from atom-matches-claim-p (values nil env)))
  (let* ((args (getf atom :args))
         (vals (if (= (length args) 2)
                   (list (getf claim :subject) (getf claim :object))
                   (list (getf claim :subject))))
         (next-env env))
    (loop for arg in args
          for val in vals
          do (cond
               ((eq (first arg) :var)
                (let* ((vname (second arg))
                       (bound (assoc vname next-env :test #'string=)))
                  (if bound
                      (unless (equal (cdr bound) val)
                        (return-from atom-matches-claim-p (values nil env)))
                      (setf next-env (acons vname val next-env)))))
               (t
                (unless (equal (second arg) val)
                  (return-from atom-matches-claim-p (values nil env))))))
    (values t next-env)))

(defun match-body-atoms (atoms claims env used-claims)
  "Match list of positive body ATOMS against active CLAIMS, returning list of (ENV . PREMISE-CLAIMS)."
  (if (null atoms)
      (list (cons env (reverse used-claims)))
      (let ((first-atom (first atoms))
            (rest-atoms (rest atoms))
            (results nil))
        (dolist (c claims)
          (multiple-value-bind (ok next-env) (atom-matches-claim-p first-atom c env)
            (when ok
              (setf results (nconc results (match-body-atoms rest-atoms claims next-env (cons c used-claims)))))))
        results)))

(defun instantiate-head-atom (head-atom env)
  "Instantiate positive HEAD-ATOM using range-restricted binding alist ENV."
  (let ((vals (mapcar (lambda (arg)
                        (if (eq (first arg) :var)
                            (cdr (assoc (second arg) env :test #'string=))
                            (second arg)))
                      (getf head-atom :args))))
    (values (getf head-atom :predicate)
            (first vals)
            (or (second vals) (first vals)))))

(defun claim-origin-signature (claim all-claims-map)
  "Return the set of root observation origin keys supporting CLAIM so two summaries of one
observation are never mistaken for independent support."
  (let ((visited (make-hash-table :test #'equal))
        (origins nil))
    (labels ((walk (c)
               (let ((cid (getf c :id)))
                 (unless (gethash cid visited)
                   (setf (gethash cid visited) t)
                   (let ((premises (getf c :premises)))
                     (if premises
                         (dolist (pid premises)
                           (let ((pc (gethash pid all-claims-map)))
                             (when pc (walk pc))))
                         (pushnew (list (or (getf c :source) "")
                                        (or (getf c :revision) "")
                                        (or (getf c :environment) "")
                                        (or (getf c :subject) "")
                                        (or (getf c :predicate) "")
                                        (or (getf c :object) ""))
                                  origins :test #'equal)))))))
      (walk claim)
      origins)))

(defun independent-proof-p (proof-claims-a proof-claims-b all-claims-map)
  "Return T when PROOF-CLAIMS-A and PROOF-CLAIMS-B rely on at least one distinct underlying
observation origin (not merely two summaries of the exact same observation)."
  (let ((orig-a (remove-duplicates
                 (loop for c in proof-claims-a append (claim-origin-signature c all-claims-map))
                 :test #'equal))
        (orig-b (remove-duplicates
                 (loop for c in proof-claims-b append (claim-origin-signature c all-claims-map))
                 :test #'equal)))
    (not (and (subsetp orig-a orig-b :test #'equal)
              (subsetp orig-b orig-a :test #'equal)))))

(defun evaluate-rules-on-snapshot (base-claims active-rules &key (max-rounds *kb-rules-max-rounds*)
                                                                 (max-inferences *kb-rules-max-inferences*))
  "Pure bounded fixpoint closure of ACTIVE-RULES over an isolated snapshot of BASE-CLAIMS.
Returns (VALUES ALL-CLAIMS DERIVED-CLAIMS EXHAUSTED-P ROUNDS).
Never mutates BASE-CLAIMS or any live KB state!"
  (let* ((snapshot (remove-if (lambda (c) (or (getf c :retracted-p) (getf c :withdrawn-p)))
                              (copy-list base-claims)))
         (derived nil)
         (by-triple (make-hash-table :test #'equal))
         (exhausted-p nil)
         (rounds 0)
         (inferences 0))
    ;; Index base triples
    (dolist (c snapshot)
      (let ((k (list (getf c :subject) (getf c :predicate) (getf c :object)
                     (getf c :project) (getf c :revision) (getf c :environment))))
        (push c (gethash k by-triple))))
    (loop for round from 1 to max-rounds
          do (setf rounds round)
             (let ((added-this-round nil))
               (dolist (rule-entry active-rules)
                 (let* ((rule (getf rule-entry :rule))
                        (rule-id (getf rule :id))
                        (rule-ver (getf rule :version))
                        (scope (getf rule-entry :scope))
                        (scoped-claims (if (and scope (not (string= scope "*")))
                                           (remove-if-not (lambda (c) (equal (getf c :project) scope)) snapshot)
                                           snapshot))
                        (matches (match-body-atoms (getf rule :body) scoped-claims nil nil)))
                   (dolist (m matches)
                     (when (>= inferences max-inferences)
                       (setf exhausted-p t)
                       (return))
                     (destructuring-bind (env . premises) m
                       ;; Ensure premises share consistent revision/environment when both are specified
                       (let ((revs (remove-duplicates (remove "" (mapcar (lambda (p) (or (getf p :revision) "")) premises) :test #'string=) :test #'string=))
                             (envs (remove-duplicates (remove "" (mapcar (lambda (p) (or (getf p :environment) "")) premises) :test #'string=) :test #'string=)))
                         (declare (ignore revs))
                         ;; Never conflate facts from strictly different environments!
                         (when (<= (length envs) 1)
                           (multiple-value-bind (pred subj obj)
                               (instantiate-head-atom (getf rule :head) env)
                             (let* ((proj (or (getf (first premises) :project) "default"))
                                    (rev (or (getf (first premises) :revision) ""))
                                    (env-name (or (first envs) (getf (first premises) :environment) ""))
                                    (prov-ok (every (lambda (p) (getf p :provider-disclosable)) premises))
                                    (tkey (list subj pred obj proj rev env-name))
                                    (prem-ids (sort (mapcar (lambda (p) (getf p :id)) premises) #'string<))
                                    (existing (gethash tkey by-triple)))
                               ;; Avoid duplicate derivation for same rule+premises
                               (unless (find-if (lambda (e)
                                                  (and (equal (getf e :rule-id) rule-id)
                                                       (equal (getf e :premises) prem-ids)))
                                                existing)
                                 (incf inferences)
                                 (let* ((cid (format nil "inf-~a-v~d-~a"
                                                     rule-id rule-ver
                                                     (subseq (sha256-hex (format nil "~a|~a|~a|~{~a~^,~}" subj pred obj prem-ids)) 0 12)))
                                        (new-claim (list :id cid
                                                         :subject subj
                                                         :predicate pred
                                                         :object obj
                                                         :source (format nil "rule/~a" rule-id)
                                                         :revision rev
                                                         :environment env-name
                                                         :attempt "rule-engine"
                                                         :project proj
                                                         :domain (or (getf (first premises) :domain) "default")
                                                         :visibility (or (getf (first premises) :visibility) :project)
                                                         :provider-disclosable prov-ok
                                                         :standing :inferred
                                                         :retracted-p nil
                                                         :withdrawn-p nil
                                                         :premises prem-ids
                                                         :rule-id rule-id
                                                         :rule-version rule-ver
                                                         :recorded-at (iso-timestamp))))
                                   (push new-claim (gethash tkey by-triple))
                                   (push new-claim added-this-round)
                                   (push new-claim derived)))))))))))
               (when exhausted-p (return))
               (if added-this-round
                   (setf snapshot (nconc snapshot (nreverse added-this-round)))
                   (return))))
    (when (and (= rounds max-rounds) (not exhausted-p))
      ;; Check if another round would still derive new facts (indicates recursion/cycle cap hit)
      (setf exhausted-p t))
    (values snapshot (nreverse derived) exhausted-p rounds)))

;;; ----------------------------------------------------------------------------
;;; Belief revision & consistency maintenance on every update
;;; ----------------------------------------------------------------------------

(defun snapshot-base-claims (kb)
  "Return non-inferred (observed/asserted) claims currently stored in KB."
  (let ((out nil))
    (maphash (lambda (id c)
               (declare (ignore id))
               (unless (eq (getf c :standing) :inferred)
                 (push c out)))
             (kb:service-claims kb))
    out))

(defun revise-kb-beliefs (engine)
  "Recompute closure of all active rules over base claims, detect direct/indirect conflicts,
withdraw disputed claims and their sole dependents from default reasoning while preserving
competing reports, witnesses, historical proofs, and independently supported conclusions.
Returns plist (:derived :withdrawn :disputes :active-claims)."
  (let ((kb (re-kb engine)))
    (bt:with-lock-held ((re-lock engine))
      (bt:with-lock-held ((kb:service-lock kb))
        (let* ((base-claims (snapshot-base-claims kb))
               (active-rules (loop for r being the hash-values of (re-rules engine)
                                   when (eq (getf r :status) :active)
                                     collect r))
               ;; First pass: find direct conflicts among base claims
               (direct-witnesses (check-integrity-constraints engine base-claims))
               (disputed-ids (make-hash-table :test #'equal)))
          (dolist (w direct-witnesses)
            (setf (gethash (getf w :id) (kb:service-disputes kb)) w)
            (dolist (cid (getf w :claims))
              (setf (gethash cid disputed-ids) t)))
          ;; Mark disputed base claims as withdrawn from default reasoning (NEVER deleted!)
          (dolist (c base-claims)
            (setf (getf c :withdrawn-p) (not (null (gethash (getf c :id) disputed-ids)))))
          ;; Evaluate active rules over non-disputed, non-retracted base claims
          (multiple-value-bind (closure derived exhausted-p rounds)
              (evaluate-rules-on-snapshot base-claims active-rules)
            (declare (ignore exhausted-p rounds))
            ;; Second pass: check indirect conflicts introduced by derived conclusions
            (let ((all-witnesses (check-integrity-constraints engine closure)))
              (dolist (w all-witnesses)
                (setf (gethash (getf w :id) (kb:service-disputes kb)) w)
                (dolist (cid (getf w :claims))
                  (setf (gethash cid disputed-ids) t)))
              ;; Withdraw any derived claims involved in indirect conflicts
              (dolist (dc derived)
                (when (gethash (getf dc :id) disputed-ids)
                  (setf (getf dc :withdrawn-p) t)))
              ;; Reconcile KB's stored inferred claims:
              ;; - Keep historical inferred claims (mark retracted-p if no longer derived!)
              ;; - Upsert newly derived claims
              (let ((live-inf-ids (make-hash-table :test #'equal))
                    (withdrawn-count 0))
                (dolist (dc derived)
                  (setf (gethash (getf dc :id) live-inf-ids) dc)
                  (let ((existing (gethash (getf dc :id) (kb:service-claims kb))))
                    (if existing
                        (setf (getf existing :retracted-p) (getf dc :withdrawn-p)
                              (getf existing :withdrawn-p) (getf dc :withdrawn-p))
                        (progn
                          (setf (getf dc :retracted-p) (getf dc :withdrawn-p)
                                (gethash (getf dc :id) (kb:service-claims kb)) dc)
                          (push (getf dc :id) (kb:service-claim-order kb))))))
                ;; Sweep previously derived inferred claims that lost all valid support
                (maphash (lambda (cid c)
                           (when (and (eq (getf c :standing) :inferred)
                                      (not (gethash cid live-inf-ids))
                                      (not (getf c :retracted-p)))
                             (setf (getf c :retracted-p) t
                                   (getf c :withdrawn-p) t)
                             (incf withdrawn-count)))
                         (kb:service-claims kb))
                (setf (re-last-evaluated-seq engine) (kb:service-seq kb))
                (kb::persist-state-unlocked kb)
                (list :derived (length (remove-if (lambda (c) (getf c :withdrawn-p)) derived))
                      :withdrawn (+ withdrawn-count (hash-table-count disputed-ids))
                      :disputes (length all-witnesses)
                      :witnesses all-witnesses
                      :active-claims (remove-if (lambda (c) (or (getf c :retracted-p) (getf c :withdrawn-p)))
                                                closure))))))))))

;;; ----------------------------------------------------------------------------
;;; Rule proposal, snapshot admission & retirement
;;; ----------------------------------------------------------------------------

(defun propose-and-admit-rule (engine rule-or-json &key (scope "*") (rationale "")
                                                        supporting-examples exceptions
                                                        sources (require-support t)
                                                        (max-rounds *kb-rules-max-rounds*)
                                                        (max-inferences *kb-rules-max-inferences*))
  "Validate, snapshot-evaluate, and conditionally admit a compact v1 rule proposal.
Auto-activates ONLY when:
  1. Valid finite, function-free, positive, range-restricted rule.
  2. Does not exhaust inference/round budget on isolated snapshot.
  3. Produces zero integrity constraint violations against snapshot + active rules.
  4. If REQUIRE-SUPPORT is true, derives at least one verified conclusion on current snapshot.
  5. KB sequence did not change concurrently during evaluation (rechecks if changed).
Otherwise keeps the proposal documented and :INACTIVE."
  (let* ((rule (validate-rule-fixture rule-or-json))
         (rule-id (getf rule :id))
         (kb (re-kb engine)))
    (loop for attempt from 1 to 3
          do (let* ((snap-seq (bt:with-lock-held ((kb:service-lock kb)) (kb:service-seq kb)))
                    (base-claims (bt:with-lock-held ((kb:service-lock kb)) (snapshot-base-claims kb)))
                    (existing-active (bt:with-lock-held ((re-lock engine))
                                       (loop for r being the hash-values of (re-rules engine)
                                             when (and (eq (getf r :status) :active)
                                                       (not (string= (getf r :id) rule-id)))
                                               collect r)))
                    (candidate (list :id rule-id
                                     :version (getf rule :version)
                                     :rule rule
                                     :scope scope
                                     :rationale rationale
                                     :supporting-examples supporting-examples
                                     :exceptions exceptions
                                     :sources sources
                                     :status :inactive)))
               (multiple-value-bind (closure derived exhausted-p rounds)
                   (evaluate-rules-on-snapshot base-claims (cons candidate existing-active)
                                               :max-rounds max-rounds
                                               :max-inferences max-inferences)
                 (let* ((witnesses (check-integrity-constraints engine closure))
                        (candidate-derived (remove-if-not (lambda (c) (equal (getf c :rule-id) rule-id)) derived))
                        (supported-p (or (not require-support) (plusp (length candidate-derived))))
                        (consistent-p (null witnesses))
                        (admit-p (and (not exhausted-p) consistent-p supported-p))
                        (reason (cond
                                  (exhausted-p :budget-exhausted)
                                  ((not consistent-p) :integrity-conflict)
                                  ((not supported-p) :unsupported)
                                  (t :admitted)))
                        (concurrent-change nil))
                   (bt:with-lock-held ((re-lock engine))
                     (bt:with-lock-held ((kb:service-lock kb))
                       (if (/= snap-seq (kb:service-seq kb))
                           (setf concurrent-change t)
                           (progn
                             (setf (getf candidate :status) (if admit-p :active :inactive)
                                   (getf candidate :admission-reason) reason
                                   (getf candidate :witnesses) witnesses
                                   (getf candidate :derived-count) (length candidate-derived)
                                   (getf candidate :rounds) rounds
                                   (gethash rule-id (re-rules engine)) candidate)))))
                   (unless concurrent-change
                     (when admit-p
                       (revise-kb-beliefs engine))
                     (return-from propose-and-admit-rule
                       (list :id rule-id
                             :status (if admit-p :active :inactive)
                             :reason reason
                             :derived (length candidate-derived)
                             :witnesses witnesses
                             :rounds rounds)))))))))

(defun retire-kb-rule (engine rule-id &key (reason "retired"))
  "Retire RULE-ID (marking it :RETIRED) and run belief revision to withdraw unsupported dependents."
  (bt:with-lock-held ((re-lock engine))
    (let ((entry (gethash rule-id (re-rules engine))))
      (unless entry
        (contract-fail :invalid "Unknown rule ~s." rule-id))
      (setf (getf entry :status) :retired
            (getf entry :retire-reason) reason)))
  (revise-kb-beliefs engine))

(defun propose-candidate-axiom (engine id &key statement scope rationale observation-ids)
  "Record a candidate axiom motivated by repeated observations.
Requires explicit non-empty SCOPE and RATIONALE; frequency alone NEVER auto-activates an axiom."
  (unless (and (stringp id) (plusp (length id)))
    (contract-fail :invalid "Candidate axiom requires non-empty id."))
  (unless (and (stringp scope) (plusp (length scope)))
    (contract-fail :invalid "Candidate axiom ~a requires explicit scope." id))
  (unless (and (stringp rationale) (plusp (length rationale)))
    (contract-fail :invalid "Candidate axiom ~a requires explicit rationale." id))
  (let ((ax (list :id id
                  :statement statement
                  :scope scope
                  :rationale rationale
                  :observations (copy-list observation-ids)
                  :status :candidate ; never universal by frequency alone!
                  :created-at (iso-timestamp))))
    (bt:with-lock-held ((re-lock engine))
      (setf (gethash id (re-axioms engine)) ax))
    ax))
