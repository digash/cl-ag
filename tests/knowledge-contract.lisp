;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)
(unless (fboundp 'cl-ag::validate-plan)
  (load (truename (merge-pathnames "../src/knowledge-contract.lisp" *load-truename*))))

(defpackage #:cl-ag-contract-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:json #:com.inuoe.jzon))
  (:documentation "Standalone tests for Ticket C: v1 knowledge contract, vocabulary, and plan validation."))

(in-package #:cl-ag-contract-tests)

(defmacro assert-contract-error ((&optional expected-code) &body body)
  `(handler-case
       (progn ,@body (error "Expected CONTRACT-ERROR, but succeeded."))
     (cl-ag::contract-error (c)
       ,@(when expected-code
           `((assert (eq (cl-ag::contract-error-code c) ,expected-code) nil
                     "Expected contract error code ~s, got ~s (~a)"
                     ,expected-code (cl-ag::contract-error-code c) c)))
       t)))

(defparameter *plan-fixture-json*
  "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"Explain a failing consumer build\",\"tasks\":[{\"id\":\"t1\",\"goal\":\"Reproduce on the pinned dependency\",\"requires\":[],\"inputs\":[\"repo1/rev1\"],\"assumptions\":[\"c1\"],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":8,\"seconds\":300,\"usd\":1.0}}]}")

(defparameter *obs-fixture-json*
  "{\"v\":1,\"op\":\"observe\",\"request\":\"q1\",\"data\":{\"attempt\":\"a1\",\"subject\":\"result1\",\"predicate\":\"earl:outcome\",\"object\":\"earl:failed\",\"source\":\"fixture1\",\"revision\":\"rev1\",\"environment\":\"env1\",\"at\":\"2026-12-16T10:00:00Z\"}}")

(defparameter *rule-fixture-json*
  "{\"id\":\"communication\",\"version\":1,\"head\":[\"prov:wasInformedBy\",\"?b\",\"?a\"],\"body\":[[\"prov:used\",\"?b\",\"?x\"],[\"prov:wasGeneratedBy\",\"?x\",\"?a\"]]}")

(defun test-vocabulary-roundtrip ()
  ;; Exact-case standard vocabulary round-trip
  (dolist (term cl-ag::*core-vocabulary-terms*)
    (let* ((iri (cl-ag::expand-term term))
           (back (cl-ag::compact-term iri)))
      (assert (string= back term) nil "Expected ~s -> ~s -> ~s" term iri back)
      (assert (cl-ag::full-iri-p iri))))
  ;; Case sensitivity: prov:wasGeneratedBy != prov:wasgeneratedby
  (assert (not (string= (cl-ag::expand-term "prov:wasGeneratedBy")
                        (cl-ag::expand-term "prov:wasgeneratedby"))))
  (assert (string= (cl-ag::compact-term "http://www.w3.org/ns/prov#wasGeneratedBy")
                   "prov:wasGeneratedBy"))
  ;; Source-specific relations kept distinct from standard ontologies
  (let ((g-iri (cl-ag::expand-term "graphify:imports")))
    (assert (uiop:string-prefix-p "urn:cl-ag:source:graphify:" g-iri))
    (assert (string= (cl-ag::compact-term g-iri) "graphify:imports")))
  ;; Unknown prefix rejected
  (assert-contract-error (:invalid)
    (cl-ag::expand-term "unknown:foo"))
  ;; Ambiguous extra mapping rejected
  (assert-contract-error (:conflict)
    (cl-ag::expand-term "prov:used"
                        :extra-namespaces '(("prov" . "https://evil.example/prov#"))))
  ;; Executable syntax rejected
  (assert-contract-error (:invalid)
    (cl-ag::expand-term "prov:#.(eval '(+ 1 2))"))
  ;; Literals vs entity IDs remain distinct
  (let ((ent (cl-ag::parse-rdf-term "earl:failed"))
        (lit (cl-ag::parse-rdf-term (cl-ag:json-object "literal" "earl:failed" "datatype" "xsd:string"))))
    (assert (cl-ag::entity-ref-p ent))
    (assert (not (cl-ag::typed-literal-p ent)))
    (assert (cl-ag::typed-literal-p lit))
    (assert (not (cl-ag::entity-ref-p lit)))
    (assert (string= (cl-ag::serialize-rdf-term ent :compact t) "earl:failed"))
    (assert (hash-table-p (cl-ag::serialize-rdf-term lit :compact t)))))

(defun test-plan-validation-and-revision ()
  ;; Valid v1 fixture round-trip
  (let* ((plan (cl-ag::validate-plan *plan-fixture-json*))
         (rt-json (json:stringify (cl-ag::plan->json-object plan)))
         (plan2 (cl-ag::validate-plan rt-json)))
    (assert (string= (getf plan :plan) "p1"))
    (assert (= (getf plan :version) 1))
    (assert (string= (getf plan :digest) (getf plan2 :digest))))
  ;; Reject unknown check
  (assert-contract-error (:invalid)
    (cl-ag::validate-plan
     "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"x\",\"tasks\":[{\"id\":\"t1\",\"goal\":\"g\",\"requires\":[],\"inputs\":[],\"assumptions\":[],\"checks\":[\"no-such-check\"],\"role\":\"implementer\",\"budget\":{\"calls\":1,\"seconds\":10,\"usd\":0.1}}]}"))
  ;; Reject negative / zero budget
  (assert-contract-error (:invalid)
    (cl-ag::validate-plan
     "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"x\",\"tasks\":[{\"id\":\"t1\",\"goal\":\"g\",\"requires\":[],\"inputs\":[],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":0,\"seconds\":10,\"usd\":0.1}}]}"))
  ;; Reject duplicate task IDs
  (assert-contract-error (:conflict)
    (cl-ag::validate-plan
     "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"x\",\"tasks\":[{\"id\":\"t1\",\"goal\":\"g1\",\"requires\":[],\"inputs\":[],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":1,\"seconds\":10,\"usd\":0.1}},{\"id\":\"t1\",\"goal\":\"g2\",\"requires\":[],\"inputs\":[],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":1,\"seconds\":10,\"usd\":0.1}}]}"))
  ;; Reject missing dependency
  (assert-contract-error (:invalid)
    (cl-ag::validate-plan
     "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"x\",\"tasks\":[{\"id\":\"t1\",\"goal\":\"g\",\"requires\":[\"t99\"],\"inputs\":[],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":1,\"seconds\":10,\"usd\":0.1}}]}"))
  ;; Reject task dependency cycle (t1 -> t2 -> t1)
  (assert-contract-error (:invalid)
    (cl-ag::validate-plan
     "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"x\",\"tasks\":[{\"id\":\"t1\",\"goal\":\"g1\",\"requires\":[\"t2\"],\"inputs\":[],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":1,\"seconds\":10,\"usd\":0.1}},{\"id\":\"t2\",\"goal\":\"g2\",\"requires\":[\"t1\"],\"inputs\":[],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":1,\"seconds\":10,\"usd\":0.1}}]}"))
  ;; Valid plan revision with reason & affected tasks
  (let* ((v1 (cl-ag::validate-plan *plan-fixture-json*))
         (v2-json "{\"v\":1,\"plan\":\"p1\",\"version\":2,\"objective\":\"Explain a failing consumer build\",\"reason\":\"Pinned revision updated\",\"affectedTasks\":[\"t1\"],\"tasks\":[{\"id\":\"t1\",\"goal\":\"Reproduce on rev2\",\"requires\":[],\"inputs\":[\"repo1/rev2\"],\"assumptions\":[\"c1\"],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":8,\"seconds\":300,\"usd\":1.0}}]}")
         (rev (cl-ag::validate-plan-revision v1 v2-json)))
    (assert (= (getf rev :version) 2))
    (assert (= (getf rev :parent-version) 1))
    (assert (equal (getf rev :affected-tasks) '("t1"))))
  ;; Reject version skip (v1 -> v3)
  (let ((v1 (cl-ag::validate-plan *plan-fixture-json*)))
    (assert-contract-error (:conflict)
      (cl-ag::validate-plan-revision
       v1
       "{\"v\":1,\"plan\":\"p1\",\"version\":3,\"objective\":\"x\",\"reason\":\"skip\",\"affectedTasks\":[\"t1\"],\"tasks\":[{\"id\":\"t1\",\"goal\":\"g\",\"requires\":[],\"inputs\":[],\"assumptions\":[],\"checks\":[\"fixture-build\"],\"role\":\"implementer\",\"budget\":{\"calls\":1,\"seconds\":10,\"usd\":0.1}}]}"))))

(defun test-observation-identity-and-disputes ()
  ;; Round-trip observation fixture & stable repeated imports
  (let* ((o1 (cl-ag::validate-observation *obs-fixture-json* :project "proj1" :repo-id "repo1"))
         (rt (json:stringify (cl-ag::observation->json-object o1)))
         (o2 (cl-ag::validate-observation rt :project "proj1" :repo-id "repo1")))
    (assert (string= (getf o1 :predicate) "http://www.w3.org/ns/earl#outcome"))
    (assert (string= (getf o1 :object) "http://www.w3.org/ns/earl#failed"))
    (assert (string= (getf o1 :digest) (getf o2 :digest)))
    (assert (string= (getf o1 :claim-key) (getf o2 :claim-key))))
  ;; Reject caller-supplied trust labels
  (assert-contract-error (:invalid)
    (cl-ag::validate-observation
     "{\"v\":1,\"op\":\"observe\",\"request\":\"q2\",\"actor\":\"spoof\",\"data\":{\"attempt\":\"a1\",\"subject\":\"result1\",\"predicate\":\"earl:outcome\",\"object\":\"earl:failed\",\"source\":\"fixture1\",\"revision\":\"rev1\",\"environment\":\"env1\",\"at\":\"2026-12-16T10:00:00Z\"}}"))
  (assert-contract-error (:invalid)
    (cl-ag::validate-observation
     "{\"v\":1,\"op\":\"observe\",\"request\":\"q3\",\"data\":{\"standing\":\"verified\",\"attempt\":\"a1\",\"subject\":\"result1\",\"predicate\":\"earl:outcome\",\"object\":\"earl:failed\",\"source\":\"fixture1\",\"revision\":\"rev1\",\"environment\":\"env1\",\"at\":\"2026-12-16T10:00:00Z\"}}"))
  ;; Two repos with the same relative path have distinct identities & claim keys
  (let ((id-a (cl-ag::make-repo-entity-id "repoA" "src/schema.json" "r1"))
        (id-b (cl-ag::make-repo-entity-id "repoB" "src/schema.json" "r1")))
    (assert (not (string= id-a id-b)))
    (let ((k-a (cl-ag::normalize-claim-key :subject id-a :predicate "earl:outcome" :object "earl:failed"
                                           :repo "repoA" :revision "r1" :environment "env1"))
          (k-b (cl-ag::normalize-claim-key :subject id-b :predicate "earl:outcome" :object "earl:failed"
                                           :repo "repoB" :revision "r1" :environment "env1")))
      (assert (not (string= k-a k-b)))))
  ;; Multiple attempts on same target produce distinct claim keys
  (let ((k1 (cl-ag::normalize-claim-key :subject "result1" :predicate "earl:outcome" :object "earl:failed"
                                        :project "p1" :revision "r1" :environment "env1" :attempt "a1"))
        (k2 (cl-ag::normalize-claim-key :subject "result1" :predicate "earl:outcome" :object "earl:failed"
                                        :project "p1" :revision "r1" :environment "env1" :attempt "a2")))
    (assert (not (string= k1 k2))))
  ;; Two incompatible reports for one exact result create a dispute witness
  (let* ((c1 (list :id "c1" :subject "urn:res:1" :predicate (cl-ag::expand-term "earl:outcome")
                   :object (cl-ag::expand-term "earl:failed")
                   :project "p1" :revision "r1" :environment "env1"))
         (c2 (list :id "c2" :subject "urn:res:1" :predicate (cl-ag::expand-term "earl:outcome")
                   :object (cl-ag::expand-term "earl:passed")
                   :project "p1" :revision "r1" :environment "env1"))
         (c3 (list :id "c3" :subject "urn:res:1" :predicate (cl-ag::expand-term "earl:outcome")
                   :object (cl-ag::expand-term "earl:passed")
                   :project "p1" :revision "r2" :environment "env1"))
         (w (cl-ag::detect-outcome-dispute c1 c2))
         (no-w (cl-ag::detect-outcome-dispute c1 c3)))
    (assert w)
    (assert (eq (getf w :kind) :dispute-witness))
    (assert (equal (getf w :claims) '("c1" "c2")))
    (assert (null no-w)))
  ;; Reciprocal knowledge relationships are valid (no cycle rejection on knowledge facts)
  (let ((obs-ab (cl-ag::validate-observation
                 "{\"v\":1,\"op\":\"observe\",\"request\":\"r-ab\",\"data\":{\"attempt\":\"a1\",\"subject\":\"urn:cl-ag:entity:n1\",\"predicate\":\"dcterms:references\",\"object\":\"urn:cl-ag:entity:n2\",\"source\":\"s1\",\"revision\":\"r1\",\"environment\":\"e1\",\"at\":\"2026-12-16T10:00:00Z\"}}"))
        (obs-ba (cl-ag::validate-observation
                 "{\"v\":1,\"op\":\"observe\",\"request\":\"r-ba\",\"data\":{\"attempt\":\"a1\",\"subject\":\"urn:cl-ag:entity:n2\",\"predicate\":\"dcterms:references\",\"object\":\"urn:cl-ag:entity:n1\",\"source\":\"s1\",\"revision\":\"r1\",\"environment\":\"e1\",\"at\":\"2026-12-16T10:00:00Z\"}}")))
    (assert (string= (getf obs-ab :subject) (getf obs-ba :object)))
    (assert (string= (getf obs-ab :object) (getf obs-ba :subject)))))

(defun test-rule-fixture-and-bounds ()
  ;; Round-trip compact rule fixture
  (let* ((rule (cl-ag::validate-rule-fixture *rule-fixture-json*))
         (rt (json:stringify (cl-ag::rule-fixture->json-object rule)))
         (rule2 (cl-ag::validate-rule-fixture rt)))
    (assert (string= (getf rule :id) "communication"))
    (assert (string= (getf rule :digest) (getf rule2 :digest))))
  ;; Reject non-range-restricted rule (head variable ?z absent from body)
  (assert-contract-error (:invalid)
    (cl-ag::validate-rule-fixture
     "{\"id\":\"bad\",\"version\":1,\"head\":[\"prov:wasInformedBy\",\"?b\",\"?z\"],\"body\":[[\"prov:used\",\"?b\",\"?x\"]]}"))
  ;; Reject negation
  (assert-contract-error (:invalid)
    (cl-ag::validate-rule-fixture
     "{\"id\":\"neg\",\"version\":1,\"head\":[\"prov:wasInformedBy\",\"?b\",\"?a\"],\"body\":[[\"not\",\"?b\",\"?a\"]]}"))
  ;; Reject oversized JSON
  (assert-contract-error (:limit)
    (cl-ag::parse-bounded-json (format nil "{\"a\":\"~a\"}" (make-string 1024 :initial-element #\x))
                               :max-bytes 256))
  ;; Canonical payload digest is key-order invariant
  (let ((d1 (cl-ag::canonical-payload-digest (cl-ag::parse-bounded-json "{\"b\":2,\"a\":1}")))
        (d2 (cl-ag::canonical-payload-digest (cl-ag::parse-bounded-json "{\"a\":1,\"b\":2}"))))
    (assert (string= d1 d2))))

(defun run-contract-tests ()
  (test-vocabulary-roundtrip)
  (test-plan-validation-and-revision)
  (test-observation-identity-and-disputes)
  (test-rule-fixture-and-bounds)
  (format t "PASS: all Ticket C knowledge-contract checks.~%")
  t)

(run-contract-tests)
