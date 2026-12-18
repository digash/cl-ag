;;;; -*- mode: lisp -*-
;;;; Ticket A executable storage & rules contract fixture for VivaceGraph 5.1.0
;;;; Run with:
;;;;   guix shell --pure -L modules sbcl -e '(@ (cl-ag packages lisp) sbcl-vivace-graph)' -- \
;;;;     sbcl --noinform --no-sysinit --no-userinit --non-interactive --load tests/vivace-graph-fixture.lisp

(require :asdf)
(asdf:load-system "graph-db/rules")

;; Verify web-free: hunchentoot, clack, and ningle must NOT be loaded
(assert (null (find-package :hunchentoot)) nil "graph-db/rules unexpectedly loaded hunchentoot!")
(assert (null (find-package :clack)) nil "graph-db/rules unexpectedly loaded clack!")
(assert (null (find-package :ningle)) nil "graph-db/rules unexpectedly loaded ningle!")

(defpackage #:vg-fixture-test
  (:use #:cl #:graph-db #:graph-db.spacetime #:graph-db.rules)
  (:shadowing-import-from #:graph-db.spacetime #:standing))

(in-package #:vg-fixture-test)

(defparameter *gname* :vg-ticket-a-fixture)

(eval-when (:load-toplevel :execute)
  (setf (gethash *gname* graph-db::*schema-node-metadata*) nil))

(def-claim-classes fx-claim :vg-ticket-a-fixture)
(def-rules-schema :vg-ticket-a-fixture)

(defun make-temp-dir (prefix)
  (let ((path (format nil "/tmp/~a-~d-~d/" prefix (sb-posix:getpid) (random 1000000 (make-random-state t)))))
    (ensure-directories-exist (format nil "~a.keep" path))
    path))

(defun run-vg-fixture ()
  (log:config :error)
  (let* ((root (make-temp-dir "vg51-fixture"))
         (sys-dir (format nil "~asys/" root))
         (db-dir (format nil "~adb/" root))
         (restored-dir (format nil "~arestored/" root)))
    (ensure-directories-exist (format nil "~a.keep" sys-dir))
    (ensure-directories-exist (format nil "~a.keep" db-dir))
    (ensure-directories-exist (format nil "~a.keep" restored-dir))
    (unwind-protect
         (let ((graph-db::*system-directory* sys-dir)
               (graph-db::*type-registry* nil))
           ;; 1. Create, insert, query, rule reconciliation, claim standing, change cursor, snapshot
           (let ((g (make-graph *gname* db-dir :buffer-pool-size 500)))
             (unwind-protect
                  (let ((graph-db:*graph* g))
                    ;; Note: VivaceGraph 5.1.0 canonical-relation-p enforces [a-z0-9-]+
                    (let ((c-gen (with-transaction ((graph-db::transaction-manager g))
                                   (make-fx-claim-binary :graph g
                                                         :subject-namespace :artifact :subject-key "prod@r1"
                                                         :relation "prov-was-generated-by"
                                                         :object-namespace :agent :object-key "producer-1"
                                                         :producer "fixture" :standing :observed)))
                          (c-use (with-transaction ((graph-db::transaction-manager g))
                                   (make-fx-claim-binary :graph g
                                                         :subject-namespace :agent :subject-key "consumer-1"
                                                         :relation "prov-used"
                                                         :object-namespace :artifact :object-key "prod@r1"
                                                         :producer "fixture" :standing :observed))))
                      (assert (eq :observed (claim-standing c-gen)))
                      (assert (claim-current-p c-use))
                      ;; Change cursor strictly after c-gen yields c-use
                      (let ((after (claims-touched-after g 'fx-claim (claim-touched-at c-gen))))
                        (assert (= 1 (length after)))
                        (assert (string= "consumer-1" (claim-subject-key (first after)))))
                      ;; Install communication rule via VivaceGraph rules API
                      (let* ((rule (with-transaction ((graph-db::transaction-manager g))
                                     (make-rule :graph g
                                                :name "communication"
                                                :version "1"
                                                :family "fx-claim"
                                                :head "(claim ?c fx-claim \"agent\" ?b \"prov-was-informed-by\" \"agent\" ?a)"
                                                :body "(claim ?p1 fx-claim \"agent\" ?b \"prov-used\" \"artifact\" ?x) (claim-current ?p1) (claim ?p2 fx-claim \"artifact\" ?x \"prov-was-generated-by\" \"agent\" ?a) (claim-current ?p2)")))
                             (rep1 (run-rule g rule)))
                        (assert (eq :derived (rule-report-outcome rep1)))
                        (assert (= 1 (rule-report-derived rep1)))
                        (let ((derived (claims-by-relation g 'fx-claim "prov-was-informed-by")))
                          (assert (= 1 (length derived)))
                          (assert (eq :inferred (claim-standing (first derived))))
                          (assert (string= "consumer-1" (claim-subject-key (first derived))))
                          (assert (string= "producer-1" (claim-object-key (first derived))))
                          (assert (= 2 (length (premises-of g (first derived))))))
                        ;; Retract premise -> rerun rule -> derived claim swept (retracted, not deleted)
                        (retract-claim c-use)
                        (assert (not (claim-current-p (lookup-vertex (id c-use) :graph g))))
                        (let ((rep2 (run-rule g rule)))
                          (assert (= 1 (rule-report-swept rep2)))
                          (let ((all-inf (claims-by-relation g 'fx-claim "prov-was-informed-by")))
                            (assert (= 1 (length all-inf)))
                            (assert (not (claim-current-p (first all-inf))))))
                        ;; Reopen premise (new in 5.1.0!) -> rerun rule -> re-derived!
                        (reopen-claim (lookup-vertex (id c-use) :graph g))
                        (let ((rep3 (run-rule g rule)))
                          (assert (= 1 (+ (rule-report-derived rep3) (rule-report-kept rep3))))
                          (assert (some #'claim-current-p (claims-by-relation g 'fx-claim "prov-was-informed-by"))))
                        ;; History/pagination limits on claims-by-relation
                        (multiple-value-bind (page truncated)
                            (claims-by-relation g 'fx-claim "prov-used" :limit 1 :offset 0)
                          (assert (= 1 (length page)))
                          (assert (not truncated)))
                        ;; Snapshot with 5.1.0 :keep retention policy
                        (snapshot g :keep 2))))
               (close-graph g)))
           ;; 2. Reopen existing disk store and verify persistence
           (let ((g2 (open-graph *gname* db-dir :buffer-pool-size 500)))
             (unwind-protect
                  (let ((graph-db:*graph* g2))
                    (let ((inf (remove-if-not #'claim-current-p
                                              (claims-by-relation g2 'fx-claim "prov-was-informed-by"))))
                      (assert (= 1 (length inf)))
                      (assert (string= "consumer-1" (claim-subject-key (first inf))))))
               (close-graph g2)))
           ;; 3. Restore via snapshot + replay into a brand-new empty graph in a fresh directory
           (let ((g3 (make-graph *gname* restored-dir :buffer-pool-size 500)))
             (unwind-protect
                  (let ((graph-db:*graph* g3))
                    (replay g3 (merge-pathnames "txn-log/" (pathname db-dir)) :vg-fixture-test)
                    (let ((inf (remove-if-not #'claim-current-p
                                              (claims-by-relation g3 'fx-claim "prov-was-informed-by"))))
                      (assert (= 1 (length inf)))
                      (assert (string= "producer-1" (claim-object-key (first inf))))))
               (close-graph g3))))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t))))
  (format t "PASS: Ticket A VivaceGraph 5.1.0 web-free rules & disk-store fixture.~%")
  t)

(run-vg-fixture)
