;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)
(dolist (f '("../src/knowledge-contract.lisp" "../src/kb.lisp" "../src/kb-rules.lisp"))
  (load (truename (merge-pathnames f *load-truename*))))

(defpackage #:cl-ag-kb-rules-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:json #:com.inuoe.jzon))
  (:documentation "Standalone tests for Ticket H: rule admission, consistency, belief revision, recursion bounds, and alternate proofs."))

(in-package #:cl-ag-kb-rules-tests)

(defun obs (kb ctx req-id subj pred obj &key (source "s1") (rev "r1") (env "env1") (attempt "a1"))
  (cl-ag::kb-handle-request
   kb
   (cl-ag:json-object
    "v" 1 "op" "observe" "request" req-id
    "data" (cl-ag:json-object
            "attempt" attempt "subject" subj "predicate" pred "object" obj
            "source" source "revision" rev "environment" env "at" "2026-12-16T10:00:00Z"))
   ctx))

(defun active-derived-with-pred (kb pred-compact)
  (let ((pred-iri (cl-ag::expand-term pred-compact))
        (out nil))
    (maphash (lambda (id c)
               (declare (ignore id))
               (when (and (eq (getf c :standing) :inferred)
                          (not (getf c :retracted-p))
                          (not (getf c :withdrawn-p))
                          (string= (getf c :predicate) pred-iri))
                 (push c out)))
             (cl-ag::kb-claims kb))
    out))

(defun test-communication-rule-version-and-no-false-pass ()
  "Communication rule joins on exact artifact version (not basename/v2) and cannot prove build success."
  (let* ((dir (format nil "/tmp/cl-ag-h1-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (cl-ag::open-kb-service dir :use-vg nil))
         (eng (cl-ag::make-rule-engine kb))
         (ctx (cl-ag::make-client-context :actor "agent1" :project "p1" :provider-disclosable t)))
    (unwind-protect
         (progn
           ;; Producer builds artifact v1; consumer-1 uses v1; consumer-2 uses v2
           (obs kb ctx "q1" "urn:cl-ag:repo:prod@r1:artifact.json" "prov:wasGeneratedBy" "urn:cl-ag:agent:prod-1")
           (obs kb ctx "q2" "urn:cl-ag:agent:cons-1" "prov:used" "urn:cl-ag:repo:prod@r1:artifact.json")
           (obs kb ctx "q3" "urn:cl-ag:agent:cons-2" "prov:used" "urn:cl-ag:repo:prod@r2:artifact.json")
           (let ((res (cl-ag::propose-and-admit-rule
                       eng
                       "{\"id\":\"communication\",\"version\":1,\"head\":[\"prov:wasInformedBy\",\"?b\",\"?a\"],\"body\":[[\"prov:used\",\"?b\",\"?x\"],[\"prov:wasGeneratedBy\",\"?x\",\"?a\"]]}"
                       :scope "p1" :rationale "PROV-O communication derivation")))
             (assert (eq (getf res :status) :active))
             (assert (= (getf res :derived) 1))
             (let ((inf (active-derived-with-pred kb "prov:wasInformedBy")))
               (assert (= (length inf) 1))
               (assert (string= (getf (first inf) :subject) "urn:cl-ag:agent:cons-1"))
               (assert (string= (getf (first inf) :object) "urn:cl-ag:agent:prod-1")))
             ;; Build status remains open — provenance rule NEVER derives earl:outcome/earl:passed!
             (assert (null (active-derived-with-pred kb "earl:outcome")))
             ;; Retiring rule withdraws derived claim while keeping historical record; re-admitting re-derives
             (cl-ag::retire-kb-rule eng "communication" :reason "test-retire")
             (assert (null (active-derived-with-pred kb "prov:wasInformedBy")))
             ;; Historical claim still exists (retracted, not deleted)
             (assert (plusp (let ((n 0))
                              (maphash (lambda (id c) (declare (ignore id))
                                         (when (eq (getf c :standing) :inferred) (incf n)))
                                       (cl-ag::kb-claims kb))
                              n)))
             (let ((re-admit (cl-ag::propose-and-admit-rule
                              eng
                              "{\"id\":\"communication\",\"version\":2,\"head\":[\"prov:wasInformedBy\",\"?b\",\"?a\"],\"body\":[[\"prov:used\",\"?b\",\"?x\"],[\"prov:wasGeneratedBy\",\"?x\",\"?a\"]]}"
                              :scope "p1" :rationale "Re-enable")))
               (assert (eq (getf re-admit :status) :active))
               (assert (= (length (active-derived-with-pred kb "prov:wasInformedBy")) 1)))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dir) :validate t)))))

(defun test-direct-indirect-and-latent-conflicts ()
  "Conflicting proposals stay inactive; latent conflicts exposed by new facts trigger belief revision."
  (let* ((dir (format nil "/tmp/cl-ag-h2-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (cl-ag::open-kb-service dir :use-vg nil))
         (eng (cl-ag::make-rule-engine kb))
         (ctx (cl-ag::make-client-context :actor "agent1" :project "p1" :provider-disclosable t)))
    (unwind-protect
         (progn
           ;; Observed failure on res1
           (obs kb ctx "q1" "urn:res:1" "earl:outcome" "earl:failed" :source "ver1")
           (obs kb ctx "q2" "urn:res:1" "prov:used" "urn:art:1" :source "ver1")
           ;; Propose a rule that would derive earl:passed for anything using urn:art:1 -> conflicts directly!
           (let ((bad (cl-ag::propose-and-admit-rule
                       eng
                       "{\"id\":\"optimistic-pass\",\"version\":1,\"head\":[\"earl:outcome\",\"?r\",\"earl:passed\"],\"body\":[[\"prov:used\",\"?r\",\"urn:art:1\"]]}"
                       :scope "p1" :rationale "Bad guess")))
             (assert (eq (getf bad :status) :inactive))
             (assert (eq (getf bad :reason) :integrity-conflict))
             (assert (plusp (length (getf bad :witnesses)))))
           ;; Latent conflict: admit rule on res2 (no earl:outcome yet -> consistent and supported!)
           (obs kb ctx "q3" "urn:res:2" "prov:used" "urn:art:2" :source "ver1")
           (let ((r (cl-ag::propose-and-admit-rule
                     eng
                     "{\"id\":\"assume-pass-art2\",\"version\":1,\"head\":[\"earl:outcome\",\"?r\",\"earl:passed\"],\"body\":[[\"prov:used\",\"?r\",\"urn:art:2\"]]}"
                     :scope "p1" :rationale "Tentative rule")))
             (assert (eq (getf r :status) :active))
             (assert (= (length (active-derived-with-pred kb "earl:outcome")) 1))
             ;; Later a real measured earl:failed arrives for res2 -> exposes latent conflict!
             (obs kb ctx "q4" "urn:res:2" "earl:outcome" "earl:failed" :source "ver2")
             (let ((rev (cl-ag::revise-kb-beliefs eng)))
               (assert (plusp (getf rev :disputes)))
               ;; Disputed derived conclusion is withdrawn from default reasoning!
               (assert (null (active-derived-with-pred kb "earl:outcome"))))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dir) :validate t)))))

(defun test-recursion-bounds-alternate-proofs-and-axioms ()
  "Recursion bounds reject unbounded proposals; independent alternate proofs survive while duplicate summaries do not."
  (let* ((dir (format nil "/tmp/cl-ag-h3-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (cl-ag::open-kb-service dir :use-vg nil))
         (eng (cl-ag::make-rule-engine kb))
         (ctx (cl-ag::make-client-context :actor "agent1" :project "p1" :provider-disclosable t)))
    (unwind-protect
         (progn
           ;; Chain of 5 references to test low max-rounds budget exhaustion
           (obs kb ctx "r1" "urn:n:1" "dcterms:references" "urn:n:2")
           (obs kb ctx "r2" "urn:n:2" "dcterms:references" "urn:n:3")
           (obs kb ctx "r3" "urn:n:3" "dcterms:references" "urn:n:4")
           (obs kb ctx "r4" "urn:n:4" "dcterms:references" "urn:n:5")
           (let ((exhausted (cl-ag::propose-and-admit-rule
                             eng
                             "{\"id\":\"trans-ref\",\"version\":1,\"head\":[\"dcterms:references\",\"?a\",\"?c\"],\"body\":[[\"dcterms:references\",\"?a\",\"?b\"],[\"dcterms:references\",\"?b\",\"?c\"]]}"
                             :max-rounds 1 :max-inferences 2)))
             (assert (eq (getf exhausted :status) :inactive))
             (assert (eq (getf exhausted :reason) :budget-exhausted)))
           ;; Alternate proof independence check:
           ;; Two summaries of the SAME observation (same source/rev/env/triple) are NOT independent!
           (let* ((c-orig (list :id "c1" :subject "urn:x" :predicate "p" :object "o"
                                :source "ver1" :revision "r1" :environment "e1"))
                  (c-sum1 (list :id "s1" :subject "urn:x" :predicate "p" :object "o"
                                :premises '("c1") :source "summary-a"))
                  (c-sum2 (list :id "s2" :subject "urn:x" :predicate "p" :object "o"
                                :premises '("c1") :source "summary-b"))
                  (c-ind  (list :id "c2" :subject "urn:x" :predicate "p" :object "o"
                                :source "ver2" :revision "r1" :environment "e1"))
                  (cmap (make-hash-table :test #'equal)))
             (dolist (x (list c-orig c-sum1 c-sum2 c-ind))
               (setf (gethash (getf x :id) cmap) x))
             (assert (not (cl-ag::independent-proof-p (list c-sum1) (list c-sum2) cmap)))
             (assert (cl-ag::independent-proof-p (list c-sum1) (list c-ind) cmap)))
           ;; Candidate axiom requires explicit scope and rationale, stays :candidate
           (assert (handler-case (progn (cl-ag::propose-candidate-axiom eng "ax1" :statement "foo" :scope "" :rationale "x") nil)
                     (cl-ag::contract-error () t)))
           (let ((ax (cl-ag::propose-candidate-axiom eng "ax1"
                                                     :statement "Format 2 required on prod"
                                                     :scope "p1"
                                                     :rationale "Observed across 5 builds"
                                                     :observation-ids '("c1" "c2"))))
             (assert (eq (getf ax :status) :candidate))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dir) :validate t)))))

(defun run-kb-rules-tests ()
  (test-communication-rule-version-and-no-false-pass)
  (test-direct-indirect-and-latent-conflicts)
  (test-recursion-bounds-alternate-proofs-and-axioms)
  (format t "PASS: all Ticket H rule-admission and belief-revision checks.~%")
  t)

(run-kb-rules-tests)
