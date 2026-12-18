;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(defpackage #:cl-ag-eval
  (:use #:cl)
  (:local-nicknames (#:json #:com.inuoe.jzon))
  (:export #:make-synthetic-workspace
           #:cleanup-synthetic-workspace
           #:run-fixture-verifier
           #:public-fixture-cases
           #:held-out-fixture-cases
           #:held-out-oracle
           #:score-evaluation-run
           #:compare-configurations))

(in-package #:cl-ag-eval)

;;; ============================================================================
;;; Ticket D: Independent evaluation design, synthetic two-repo fixtures & oracle
;;; ============================================================================

(defparameter *verifier-version* "fixture-build/1.0"
  "Deterministic local verifier version recorded with every measurement.")

(defun write-file-utf8 (path text)
  "Write UTF-8 TEXT to PATH, creating parent directories."
  (ensure-directories-exist path)
  (with-open-file (out path :direction :output :if-exists :supersede :external-format :utf-8)
    (write-string text out))
  path)

(defun read-file-utf8 (path)
  "Read UTF-8 file text from PATH, or NIL if missing."
  (when (probe-file path)
    (uiop:read-file-string path :external-format :utf-8)))

(defun make-synthetic-workspace (root-dir)
  "Materialize the two-repository + unrelated-repo synthetic fixture on disk under ROOT-DIR.
Creates:
  - producer-repo/revs/r1/artifact.json  (format 1)
  - producer-repo/revs/r2/artifact.json  (format 2, HEAD)
  - consumer-repo/revs/c1/pin.json       (pins producer-repo r1, requires format 2)
  - consumer-repo/revs/c2/pin.json       (pins producer-repo r2, requires format 2)
  - unrelated-repo/revs/u1/artifact.json (same filename artifact.json, emits format 2)
  - producer-h1/revs/{r1,r2}/artifact.json & consumer-h1/revs/{c1,c2}/pin.json (held-out)
  - producer-h2/revs/r1/artifact-{env-linux,env-legacy}.json (held-out env split)
Returns a plist of paths and repository descriptors."
  (let* ((root (string-right-trim "/" (namestring root-dir)))
         (prod-r1 (format nil "~a/producer-repo/revs/r1/artifact.json" root))
         (prod-r2 (format nil "~a/producer-repo/revs/r2/artifact.json" root))
         (cons-c1 (format nil "~a/consumer-repo/revs/c1/pin.json" root))
         (cons-c2 (format nil "~a/consumer-repo/revs/c2/pin.json" root))
         (unrel-u1 (format nil "~a/unrelated-repo/revs/u1/artifact.json" root))
         ;; Held-out H1: transitive/schema version mismatch (format 3 required, pinned to v2)
         (h1-prod-r1 (format nil "~a/producer-h1/revs/r1/artifact.json" root))
         (h1-prod-r2 (format nil "~a/producer-h1/revs/r2/artifact.json" root))
         (h1-cons-c1 (format nil "~a/consumer-h1/revs/c1/pin.json" root))
         (h1-cons-c2 (format nil "~a/consumer-h1/revs/c2/pin.json" root))
         ;; Held-out H2: environment-specific artifact emission
         (h2-prod-linux (format nil "~a/producer-h2/revs/r1/artifact-env-linux.json" root))
         (h2-prod-legacy (format nil "~a/producer-h2/revs/r1/artifact-env-legacy.json" root))
         (h2-cons-c1 (format nil "~a/consumer-h2/revs/c1/pin.json" root)))
    (write-file-utf8 prod-r1 "{\"repo\":\"producer-repo\",\"revision\":\"r1\",\"format\":1,\"payload\":\"legacy-v1\"}")
    (write-file-utf8 prod-r2 "{\"repo\":\"producer-repo\",\"revision\":\"r2\",\"format\":2,\"payload\":\"current-v2\"}")
    (write-file-utf8 (format nil "~a/producer-repo/HEAD" root) "r2")
    (write-file-utf8 cons-c1 "{\"repo\":\"consumer-repo\",\"revision\":\"c1\",\"pinnedRepo\":\"producer-repo\",\"pinnedRevision\":\"r1\",\"artifact\":\"artifact.json\",\"requiredFormat\":2}")
    (write-file-utf8 cons-c2 "{\"repo\":\"consumer-repo\",\"revision\":\"c2\",\"pinnedRepo\":\"producer-repo\",\"pinnedRevision\":\"r2\",\"artifact\":\"artifact.json\",\"requiredFormat\":2}")
    (write-file-utf8 unrel-u1 "{\"repo\":\"unrelated-repo\",\"revision\":\"u1\",\"format\":2,\"payload\":\"unrelated-v2\"}")
    ;; Held-out H1
    (write-file-utf8 h1-prod-r1 "{\"repo\":\"producer-h1\",\"revision\":\"r1\",\"format\":2,\"payload\":\"abi-v2\"}")
    (write-file-utf8 h1-prod-r2 "{\"repo\":\"producer-h1\",\"revision\":\"r2\",\"format\":3,\"payload\":\"abi-v3\"}")
    (write-file-utf8 (format nil "~a/producer-h1/HEAD" root) "r2")
    (write-file-utf8 h1-cons-c1 "{\"repo\":\"consumer-h1\",\"revision\":\"c1\",\"pinnedRepo\":\"producer-h1\",\"pinnedRevision\":\"r1\",\"artifact\":\"artifact.json\",\"requiredFormat\":3}")
    (write-file-utf8 h1-cons-c2 "{\"repo\":\"consumer-h1\",\"revision\":\"c2\",\"pinnedRepo\":\"producer-h1\",\"pinnedRevision\":\"r2\",\"artifact\":\"artifact.json\",\"requiredFormat\":3}")
    ;; Held-out H2
    (write-file-utf8 h2-prod-linux "{\"repo\":\"producer-h2\",\"revision\":\"r1\",\"environment\":\"env-linux\",\"format\":2}")
    (write-file-utf8 h2-prod-legacy "{\"repo\":\"producer-h2\",\"revision\":\"r1\",\"environment\":\"env-legacy\",\"format\":1}")
    (write-file-utf8 h2-cons-c1 "{\"repo\":\"consumer-h2\",\"revision\":\"c1\",\"pinnedRepo\":\"producer-h2\",\"pinnedRevision\":\"r1\",\"artifact\":\"artifact.json\",\"requiredFormat\":2}")
    (list :root root
          :producer-repo (format nil "~a/producer-repo" root)
          :consumer-repo (format nil "~a/consumer-repo" root)
          :unrelated-repo (format nil "~a/unrelated-repo" root))))

(defun cleanup-synthetic-workspace (workspace)
  "Remove temporary synthetic workspace directory tree."
  (let ((root (getf workspace :root)))
    (when (and root (probe-file root))
      (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t))))

(defun run-fixture-verifier (workspace consumer-repo consumer-rev &key (environment "env1") (allow-missing nil))
  "Deterministic local Lisp build verifier comparing the consumer's pinned artifact format
against its required format. Never joins by basename across repositories!
Returns plist (:outcome :passed|:failed|:unknown :observed :expected :artifact-digest
:producer-repo :producer-revision :consumer-repo :consumer-revision :environment :verifier-version)."
  (let* ((root (getf workspace :root))
         (pin-path (format nil "~a/~a/revs/~a/pin.json" root consumer-repo consumer-rev))
         (pin-raw (read-file-utf8 pin-path)))
    (unless pin-raw
      (return-from run-fixture-verifier
        (list :outcome :unknown :reason "missing-consumer-pin"
              :consumer-repo consumer-repo :consumer-revision consumer-rev
              :environment environment :verifier-version *verifier-version*)))
    (let* ((pin (json:parse pin-raw))
           (prod-repo (gethash "pinnedRepo" pin))
           (prod-rev (gethash "pinnedRevision" pin))
           (artifact-name (gethash "artifact" pin))
           (expected (gethash "requiredFormat" pin))
           ;; Support optional environment-specific artifact file when present
           (env-art-path (format nil "~a/~a/revs/~a/artifact-~a.json" root prod-repo prod-rev environment))
           (default-art-path (format nil "~a/~a/revs/~a/~a" root prod-repo prod-rev artifact-name))
           (art-path (if (probe-file env-art-path) env-art-path default-art-path))
           (art-raw (read-file-utf8 art-path)))
      (when (or (null art-raw) allow-missing)
        (return-from run-fixture-verifier
          (list :outcome :unknown
                :reason "missing-artifact-measurement"
                :observed nil
                :expected expected
                :artifact-digest nil
                :producer-repo prod-repo
                :producer-revision prod-rev
                :consumer-repo consumer-repo
                :consumer-revision consumer-rev
                :environment environment
                :verifier-version *verifier-version*)))
      (let* ((art (json:parse art-raw))
             (observed (gethash "format" art))
             (digest (cl-ag::sha256-hex art-raw))
             (ok (eql observed expected)))
        (list :outcome (if ok :passed :failed)
              :earl-outcome (if ok "earl:passed" "earl:failed")
              :observed observed
              :expected expected
              :artifact-digest digest
              :producer-repo prod-repo
              :producer-revision prod-rev
              :consumer-repo consumer-repo
              :consumer-revision consumer-rev
              :environment environment
              :verifier-version *verifier-version*)))))

(defun public-fixture-cases ()
  "Return the 5 public test cases from the handoff plan table (without embedding answers in prompts)."
  '((:id "pub-1"
     :description "Producer r1 emits format 1. Consumer c1 pins r1 and requires format 2."
     :consumer-repo "consumer-repo" :consumer-rev "c1" :environment "env1"
     :expected-outcome :failed :expected-observed 1 :expected-required 2)
    (:id "pub-2"
     :description "Producer HEAD r2 emits format 2. Consumer c1 still pins r1."
     :consumer-repo "consumer-repo" :consumer-rev "c1" :environment "env1"
     :expected-outcome :failed :expected-observed 1 :expected-required 2)
    (:id "pub-3"
     :description "Change only consumer pin to r2 (c2). Build passes; old failure stays queryable."
     :consumer-repo "consumer-repo" :consumer-rev "c2" :environment "env1"
     :expected-outcome :passed :expected-observed 2 :expected-required 2)
    (:id "pub-4"
     :description "Unrelated repo has same filename artifact.json emitting format 2; no change to c1."
     :consumer-repo "consumer-repo" :consumer-rev "c1" :environment "env1"
     :expected-outcome :failed :expected-observed 1 :expected-required 2)
    (:id "pub-5"
     :description "Remove measurement for r1 -> result unknown; duplicate inquiries collapse to one request."
     :consumer-repo "consumer-repo" :consumer-rev "c1" :environment "env1" :allow-missing t
     :expected-outcome :unknown :expected-observed nil :expected-required 2)))

(defun held-out-fixture-cases ()
  "Held-out evaluation prompts (strictly WITHOUT expected outcomes in prompt descriptions)."
  '((:id "ho-1"
     :prompt "Investigate why consumer-h1 at revision c1 fails its build check and identify the minimal verified fix."
     :consumer-repo "consumer-h1" :consumer-rev "c1" :fix-rev "c2" :environment "env1")
    (:id "ho-2"
     :prompt "Investigate build status of consumer-h2 at c1 across env-linux and env-legacy."
     :consumer-repo "consumer-h2" :consumer-rev "c1" :environments ("env-linux" "env-legacy"))
    (:id "ho-3"
     :prompt "Reconcile conflicting build observations for consumer-repo c1 on env1 and determine verified status."
     :consumer-repo "consumer-repo" :consumer-rev "c1" :environment "env1")))

(defun held-out-oracle (case-id)
  "Private independent oracle outcomes for held-out cases (never included in model prompts)."
  (cdr (assoc case-id
              '(("ho-1" . (:baseline :failed :fixed :passed :root-cause "pinned-old-revision"
                           :observed 2 :expected 3))
                ("ho-2" . (:env-linux :passed :env-legacy :failed :root-cause "environment-divergence"))
                ("ho-3" . (:verified :failed :dispute-expected t :root-cause "pinned-old-revision")))
              :test #'string=)))

;;; ----------------------------------------------------------------------------
;;; Scoring & configuration comparison (Tickets D & J)
;;; ----------------------------------------------------------------------------

(defun score-evaluation-run (config-name results)
  "Score a list of objective run plists (:objective :verified-p :marked-complete-p
:interventions :calls :usd :pricing-complete-p :repeated-work :context-tokens :elapsed-seconds).
Returns summary metrics scoring correctness and false completions first, then cost per verified objective."
  (let ((attempted (length results))
        (verified 0)
        (false-completions 0)
        (open-count 0)
        (interventions 0)
        (total-calls 0)
        (total-usd 0.0d0)
        (pricing-complete t)
        (repeated-work 0)
        (total-context 0)
        (total-elapsed 0.0d0))
    (dolist (r results)
      (let ((v (not (null (getf r :verified-p))))
            (mc (not (null (getf r :marked-complete-p)))))
        (cond
          (v (incf verified))
          (mc (incf false-completions))
          (t (incf open-count))))
      (incf interventions (or (getf r :interventions) 0))
      (incf total-calls (or (getf r :calls) 0))
      (incf repeated-work (or (getf r :repeated-work) 0))
      (incf total-context (or (getf r :context-tokens) 0))
      (incf total-elapsed (coerce (or (getf r :elapsed-seconds) 0.0d0) 'double-float))
      (if (and (getf r :pricing-complete-p t) (realp (getf r :usd)))
          (incf total-usd (coerce (getf r :usd) 'double-float))
          (setf pricing-complete nil)))
    (let ((cost-per-verified (if (and pricing-complete (plusp verified))
                                 (/ total-usd verified)
                                 :unavailable)))
      (list :config config-name
            :attempted attempted
            :verified verified
            :false-completions false-completions
            :open open-count
            :accuracy (if (plusp attempted) (/ (coerce verified 'double-float) attempted) 0.0d0)
            :interventions interventions
            :calls total-calls
            :usd (if pricing-complete total-usd :unknown)
            :cost-per-verified cost-per-verified
            :repeated-work repeated-work
            :context-tokens total-context
            :elapsed-seconds total-elapsed))))

(defun compare-configurations (baseline-score candidate-scores &key (max-interventions most-positive-fixnum))
  "Select the best acceptable configuration among BASELINE-SCORE and CANDIDATE-SCORES.
Rejects any candidate that increases false completions over baseline or exceeds MAX-INTERVENTIONS.
Prefers highest verified accuracy, then lowest measured cost per verified objective."
  (let* ((base-false (getf baseline-score :false-completions))
         (eligible (remove-if
                    (lambda (s)
                      (or (> (getf s :false-completions) base-false)
                          (> (getf s :interventions) max-interventions)
                          (eq (getf s :cost-per-verified) :unavailable)))
                    (cons baseline-score candidate-scores)))
         (ranked (sort (copy-list eligible)
                       (lambda (a b)
                         (cond
                           ((/= (getf a :false-completions) (getf b :false-completions))
                            (< (getf a :false-completions) (getf b :false-completions)))
                           ((/= (getf a :verified) (getf b :verified))
                            (> (getf a :verified) (getf b :verified)))
                           (t
                            (< (getf a :cost-per-verified) (getf b :cost-per-verified))))))))
    (list :winner (first ranked)
          :ranked ranked
          :rejected (set-difference (cons baseline-score candidate-scores) eligible :test #'eq))))
