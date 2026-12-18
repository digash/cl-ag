;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)
(unless (fboundp 'cl-ag::validate-plan)
  (load (truename (merge-pathnames "../src/knowledge-contract.lisp" *load-truename*))))
(unless (fboundp 'cl-ag::open-kb-service)
  (load (truename (merge-pathnames "../src/kb.lisp" *load-truename*))))

(defpackage #:cl-ag-kb-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:json #:com.inuoe.jzon))
  (:documentation "Standalone tests for Ticket E: durable KB service, cursors, visibility, dedup, claims, backup/restore, and offline queue."))

(in-package #:cl-ag-kb-tests)

(defun obs-req (req-id subject pred obj &key (attempt "a1") (source "fixture1")
                                             (revision "rev1") (env "env1")
                                             (at "2026-12-16T10:00:00Z"))
  (cl-ag:json-object
   "v" 1 "op" "observe" "request" req-id
   "data" (cl-ag:json-object
           "attempt" attempt "subject" subject "predicate" pred "object" obj
           "source" source "revision" revision "environment" env "at" at)))

(defun test-two-projects-visibility-and-provider-disclosure ()
  (let* ((dir (format nil "/tmp/cl-ag-kb-e1-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (cl-ag::open-kb-service dir :domain "corp" :use-vg nil))
         (ctx-a-local (cl-ag::make-client-context :actor "alice" :project "proj-a" :domain "corp"
                                                  :visibility :project :provider-disclosable nil))
         (ctx-a-pub   (cl-ag::make-client-context :actor "alice" :project "proj-a" :domain "corp"
                                                  :visibility :project :provider-disclosable t))
         (ctx-a-prov  (cl-ag::make-client-context :actor "model" :project "proj-a" :domain "corp"
                                                  :for-provider t))
         (ctx-b       (cl-ag::make-client-context :actor "bob" :project "proj-b" :domain "corp")))
    (unwind-protect
         (progn
           ;; Record one local-only claim and one provider-disclosable claim in proj-a, and one in proj-b
           (let ((r1 (cl-ag::kb-handle-request kb (obs-req "q1" "res-secret" "earl:outcome" "earl:failed") ctx-a-local))
                 (r2 (cl-ag::kb-handle-request kb (obs-req "q2" "res-public" "earl:outcome" "earl:passed") ctx-a-pub))
                 (r3 (cl-ag::kb-handle-request kb (obs-req "q3" "res-b" "earl:outcome" "earl:failed") ctx-b)))
             (assert (integerp (gethash "revision" r1)))
             (assert (integerp (gethash "revision" r2)))
             (assert (integerp (gethash "revision" r3)))
             ;; Local user in proj-a sees both proj-a claims (not proj-b)
             (let* ((lu (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "lookup" "request" "l1") ctx-a-local))
                    (claims (cl-ag::json-get lu "data" "claims")))
               (assert (= (length claims) 2)))
             ;; Model provider in proj-a ONLY sees provider-disclosable claim (never infers from local user!)
             (let* ((lu (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "lookup" "request" "l2") ctx-a-prov))
                    (claims (cl-ag::json-get lu "data" "claims")))
               (assert (= (length claims) 1))
               (assert (search "res-public" (gethash "subject" (aref claims 0)))))
             ;; Aggregates (status) respect visibility too
             (let ((st-local (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "status" "request" "s1") ctx-a-local))
                   (st-prov  (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "status" "request" "s2") ctx-a-prov))
                   (st-b     (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "status" "request" "s3") ctx-b)))
               (assert (= 2 (cl-ag::json-get st-local "data" "claimsCount")))
               (assert (= 1 (cl-ag::json-get st-prov  "data" "claimsCount")))
               (assert (= 1 (cl-ag::json-get st-b     "data" "claimsCount"))))
             ;; Explain shows conclusion by default and expands premises/disputes on request
             (let* ((cid (cl-ag::json-get r2 "data" "claim"))
                    (ex0 (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "explain" "request" "e0"
                                                                         "data" (cl-ag:json-object "claim" cid "expand" nil))
                                                   ctx-a-pub))
                    (ex1 (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "explain" "request" "e1"
                                                                         "data" (cl-ag:json-object "claim" cid "expand" t))
                                                   ctx-a-pub)))
               (assert (null (cl-ag::json-get ex0 "data" "premises")))
               (assert (vectorp (cl-ag::json-get ex1 "data" "premises"))))
             ;; Explain enforces visibility (proj-b cannot explain proj-a claim)
             (let* ((cid (cl-ag::json-get r2 "data" "claim"))
                    (exb (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "explain" "request" "eb"
                                                                         "data" (cl-ag:json-object "claim" cid))
                                                   ctx-b)))
               (assert (equal "invalid" (cl-ag::json-get exb "error" "code"))))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dir) :validate t)))))

(defun test-dedup-conflict-cursor-restart-and-backup ()
  (let* ((dir (format nil "/tmp/cl-ag-kb-e2-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (bak (format nil "~a-bak" dir))
         (restored (format nil "~a-restored" dir))
         (ctx (cl-ag::make-client-context :actor "agent1" :project "p1" :provider-disclosable t)))
    (unwind-protect
         (let ((kb (cl-ag::open-kb-service dir :use-vg nil)))
           ;; Same timestamp on multiple observations -> strictly monotonic seq with zero gaps
           (let* ((r1 (cl-ag::kb-handle-request kb (obs-req "q1" "res1" "earl:outcome" "earl:failed"
                                                            :at "2026-12-16T10:00:00Z") ctx))
                  ;; Duplicate delivery (crash after commit before reply) returns exact original reply
                  (r1-dup (cl-ag::kb-handle-request kb (obs-req "q1" "res1" "earl:outcome" "earl:failed"
                                                                :at "2026-12-16T10:00:00Z") ctx))
                  ;; Same request ID with different payload returns conflict!
                  (r1-bad (cl-ag::kb-handle-request kb (obs-req "q1" "res1" "earl:outcome" "earl:passed"
                                                                :at "2026-12-16T10:00:00Z") ctx))
                  ;; Second observation at identical timestamp
                  (r2 (cl-ag::kb-handle-request kb (obs-req "q2" "res2" "earl:outcome" "earl:passed"
                                                            :at "2026-12-16T10:00:00Z") ctx))
                  (c2-id (cl-ag::json-get r2 "data" "claim"))
                  ;; Retract c2
                  (r3 (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "retract" "request" "q3"
                                                                      "data" (cl-ag:json-object "claim" c2-id "reason" "stale"))
                                                ctx)))
             (assert (= (gethash "revision" r1) (gethash "revision" r1-dup)))
             (assert (string= (cl-ag::json-get r1 "data" "claim") (cl-ag::json-get r1-dup "data" "claim")))
             (assert (equal "conflict" (cl-ag::json-get r1-bad "error" "code")))
             (assert (= (gethash "revision" r2) (1+ (gethash "revision" r1))))
             (assert (= (gethash "revision" r3) (1+ (gethash "revision" r2))))
             ;; Paginate changes with limit=1 across observe, observe, retract -> zero gaps
             (let* ((p1 (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "changes" "request" "ch1"
                                                                        "data" (cl-ag:json-object "since" 0 "limit" 1)) ctx))
                    (cur1 (cl-ag::json-get p1 "data" "nextCursor"))
                    (p2 (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "changes" "request" "ch2"
                                                                        "data" (cl-ag:json-object "since" cur1 "limit" 1)) ctx))
                    (cur2 (cl-ag::json-get p2 "data" "nextCursor"))
                    (p3 (cl-ag::kb-handle-request kb (cl-ag:json-object "v" 1 "op" "changes" "request" "ch3"
                                                                        "data" (cl-ag:json-object "since" cur2 "limit" 1)) ctx)))
               (assert (= 1 (gethash "seq" (aref (cl-ag::json-get p1 "data" "events") 0))))
               (assert (= 2 (gethash "seq" (aref (cl-ag::json-get p2 "data" "events") 0))))
               (assert (= 3 (gethash "seq" (aref (cl-ag::json-get p3 "data" "events") 0))))
               (assert (string= "retract" (gethash "op" (aref (cl-ag::json-get p3 "data" "events") 0))))))
           ;; Backup before close
           (cl-ag::kb-backup kb bak)
           (cl-ag::close-kb-service kb)
           ;; Reopen same store -> dedup and seq persist cleanly across restart!
           (let ((kb2 (cl-ag::open-kb-service dir :use-vg nil)))
             (unwind-protect
                  (let* ((r-again (cl-ag::kb-handle-request kb2 (obs-req "q1" "res1" "earl:outcome" "earl:failed"
                                                                         :at "2026-12-16T10:00:00Z") ctx))
                         (r4 (cl-ag::kb-handle-request kb2 (obs-req "q4" "res4" "earl:outcome" "earl:passed") ctx)))
                    (assert (= 1 (gethash "revision" r-again)))
                    (assert (= 4 (gethash "revision" r4)))
                    ;; Expire history <= 2 -> cursor since=0 signals cursor_expired with snapshot
                    (cl-ag::kb-expire-history-before kb2 2)
                    (let ((exp (cl-ag::kb-handle-request kb2 (cl-ag:json-object "v" 1 "op" "changes" "request" "che"
                                                                                "data" (cl-ag:json-object "since" 0)) ctx)))
                      (assert (equal "cursor_expired" (cl-ag::json-get exp "error" "code")))
                      (assert (= 4 (cl-ag::json-get exp "data" "snapshotSeq")))
                      (assert (= 2 (length (cl-ag::json-get exp "data" "claims"))))))
               (cl-ag::close-kb-service kb2)))
           ;; Restore from backup into brand new directory
           (let ((kb3 (cl-ag::kb-restore bak restored :use-vg nil)))
             (unwind-protect
                  (let ((st (cl-ag::kb-handle-request kb3 (cl-ag:json-object "v" 1 "op" "status" "request" "sr") ctx)))
                    (assert (= 3 (cl-ag::json-get st "data" "seq")))
                    (assert (= 1 (cl-ag::json-get st "data" "claimsCount")))) ; res1 active, res2 retracted
               (cl-ag::close-kb-service kb3))))
      (dolist (p (list dir bak restored))
        (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname p) :validate t))))))

(defun test-socket-claims-reports-and-offline-queue ()
  (let* ((dir (format nil "/tmp/cl-ag-kb-e3-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (qpath (format nil "~a/offline.sexp" dir))
         (kb (cl-ag::open-kb-service dir :use-vg nil))
         (ctx (cl-ag::make-client-context :actor "worker1" :project "p1" :provider-disclosable t))
         (sock (cl-ag::start-kb-socket-server kb :default-context ctx)))
    (unwind-protect
         (progn
           ;; Claim work atomically over Unix domain socket
           (let* ((c1 (cl-ag::kb-socket-call
                       sock (cl-ag:json-object "v" 1 "op" "claim" "request" "cl1"
                                               "data" (cl-ag:json-object "workId" "t1" "attempt" "a1"
                                                                         "run" "r1" "inputDigest" "dig1" "check" "fixture-build"
                                                                         "runBudget" (cl-ag:json-object "calls" 2 "usd" 1.0)
                                                                         "budget" (cl-ag:json-object "reserveCalls" 1 "reserveUsd" 0.25)))))
                  ;; Second exclusive owner racing for t1 gets conflict!
                  (c2 (cl-ag::kb-socket-call
                       sock (cl-ag:json-object "v" 1 "op" "claim" "request" "cl2"
                                               "data" (cl-ag:json-object "workId" "t1" "attempt" "a2" "run" "r1"))))
                  ;; Intentional replication with distinct attempt ID succeeds!
                  (c3 (cl-ag::kb-socket-call
                       sock (cl-ag:json-object "v" 1 "op" "claim" "request" "cl3"
                                               "data" (cl-ag:json-object "workId" "t1" "attempt" "a3" "run" "r1"
                                                                         "replicate" t))))
                  ;; Wrong expectedVersion on report is rejected as stale conflict!
                  (bad-rep (cl-ag::kb-socket-call
                            sock (cl-ag:json-object "v" 1 "op" "report" "request" "rp0"
                                                    "data" (cl-ag:json-object "attempt" "a1" "expectedVersion" 99 "status" "completed"))))
                  ;; Matching expectedVersion succeeds and separates job status from hypothesis truth!
                  (ok-rep (cl-ag::kb-socket-call
                           sock (cl-ag:json-object "v" 1 "op" "report" "request" "rp1"
                                                   "data" (cl-ag:json-object "attempt" "a1" "expectedVersion" 1
                                                                             "status" "completed" "hypothesisTruth" "refuted"
                                                                             "calls" 1 "usd" 0.1)))))
             (assert (string= "a1" (cl-ag::json-get c1 "data" "attempt")))
             (assert (equal "conflict" (cl-ag::json-get c2 "error" "code")))
             (assert (string= "a3" (cl-ag::json-get c3 "data" "attempt")))
             (assert (equal "conflict" (cl-ag::json-get bad-rep "error" "code")))
             (assert (string= "refuted" (cl-ag::json-get ok-rep "data" "hypothesisTruth"))))
           ;; Offline queue: when KB is offline, observations queue locally & claim is refused (stale view)
           (let ((oq (cl-ag::open-kb-offline-queue qpath)))
             (let ((q-obs (cl-ag::kb-client-request nil (obs-req "oq1" "offline-res" "earl:outcome" "earl:failed")
                                                    ctx :offline-queue oq))
                   (q-clm (cl-ag::kb-client-request nil (cl-ag:json-object "v" 1 "op" "claim" "request" "oq2"
                                                                           "data" (cl-ag:json-object "workId" "t2"))
                                                    ctx :offline-queue oq)))
               (assert (gethash "queued" q-obs))
               (assert (gethash "stale" q-obs))
               (assert (equal "unavailable" (cl-ag::json-get q-clm "error" "code")))
               (assert (gethash "stale" q-clm)))
             ;; Flush once KB is online -> replays observation and clears stale flag
             (assert (= 1 (cl-ag::kb-flush-offline-queue oq sock ctx)))
             (assert (not (cl-ag::kb-queue-stale-p oq)))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dir) :validate t)))))

(defun run-kb-tests ()
  (test-two-projects-visibility-and-provider-disclosure)
  (test-dedup-conflict-cursor-restart-and-backup)
  (test-socket-claims-reports-and-offline-queue)
  (format t "PASS: all Ticket E KB service checks.~%")
  t)

(run-kb-tests)
