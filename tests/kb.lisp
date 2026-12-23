;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)

(defpackage #:cl-ag-kb-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:kb #:cl-ag-kb))
  (:documentation "Tests for pure S-expression KB service (kb: namespace), wire safety, Guile/Elisp interop, cursors, visibility, dedup, claims, backup/restore, and offline queue."))

(in-package #:cl-ag-kb-tests)

(defun obs-sexp (req-id subject pred obj &key (attempt "a1") (source "fixture1")
                                              (revision "rev1") (env "env1")
                                              (at "2026-12-16T10:00:00Z"))
  (list :v 1 :op :observe :request req-id
        :data (list :attempt attempt :subject subject :predicate pred :object obj
                    :source source :revision revision :environment env :at at)))

(defun test-sexp-wire-safety-and-cross-lisp-interop ()
  "Verify safe non-interning sexp codec and cross-dialect readability in Common Lisp, Guile Scheme, and Emacs Lisp."
  (let* ((msg (obs-sexp "q1" "res1" "earl:outcome" "earl:failed"))
         (wire (cl-ag:sexp->string msg))
         (parsed (cl-ag:parse-bounded-sexp wire)))
    (assert (equal parsed msg))
    ;; Canonical digest is plist key-order invariant
    (assert (string= (cl-ag:canonical-sexp-digest '(:b 2 :a 1))
                     (cl-ag:canonical-sexp-digest '(:a 1 :b 2))))
    ;; Rejects reader macros (#.) and untrusted bare symbols/unknown keywords (zero interning!)
    (assert (handler-case (progn (cl-ag:parse-bounded-sexp "#.(+ 1 2)") nil)
              (cl-ag:cl-ag-error () t)))
    (assert (handler-case (progn (cl-ag:parse-bounded-sexp "(:v 1 :untrusted-new-keyword-xyz 1)") nil)
              (cl-ag:cl-ag-error () t)))
    (assert (null (find-symbol "UNTRUSTED-NEW-KEYWORD-XYZ" :keyword)))
    (assert (handler-case (progn (cl-ag:parse-bounded-sexp "(eval (+ 1 2))") nil)
              (cl-ag:cl-ag-error () t)))
    ;; Accepts Scheme booleans #t / #f
    (assert (equal '(:ok t :stale nil) (cl-ag:parse-bounded-sexp "(:ok #t :stale #f)")))
    ;; Verify Emacs Lisp natively reads wire S-expression without modification
    (multiple-value-bind (out err code)
        (uiop:run-program (list "emacs" "-Q" "--batch" "--eval"
                                (format nil "(let ((x (read ~s))) (princ (plist-get x :request)))" wire))
                          :output :string :error-output :string :ignore-error-status t)
      (declare (ignore err))
      (assert (and (zerop code) (string= out "q1"))))
    ;; Verify Guile Scheme natively reads wire S-expression without modification (if guile present)
    (let ((guile (string-trim '(#\Space #\Newline)
                              (nth-value 0 (uiop:run-program '("which" "guile") :output :string :ignore-error-status t)))))
      (when (plusp (length guile))
        (multiple-value-bind (out err code)
            (uiop:run-program (list guile "-c"
                                    (format nil "(call-with-input-string ~s (lambda (p) (let ((x (read p))) (display (list? x)))))" wire))
                              :output :string :error-output :string :ignore-error-status t)
          (declare (ignore err))
          (assert (and (zerop code) (string= out "#t"))))))))

(defun test-two-projects-visibility-and-provider-disclosure ()
  (let* ((dir (format nil "/tmp/cl-ag-kb-e1-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (kb:open-service dir :domain "corp" :use-vg nil))
         (ctx-a-local (kb:make-client-context :actor "alice" :project "proj-a" :domain "corp"
                                              :visibility :project :provider-disclosable nil))
         (ctx-a-pub   (kb:make-client-context :actor "alice" :project "proj-a" :domain "corp"
                                              :visibility :project :provider-disclosable t))
         (ctx-a-prov  (kb:make-client-context :actor "model" :project "proj-a" :domain "corp"
                                              :for-provider t))
         (ctx-b       (kb:make-client-context :actor "bob" :project "proj-b" :domain "corp")))
    (unwind-protect
         (let ((r1 (kb:observe kb ctx-a-local :request "q1" :attempt "a1" :subject "res-secret"
                               :predicate "earl:outcome" :object "earl:failed"
                               :source "f1" :revision "rev1" :environment "env1"))
               (r2 (kb:observe kb ctx-a-pub :request "q2" :attempt "a1" :subject "res-public"
                               :predicate "earl:outcome" :object "earl:passed"
                               :source "f1" :revision "rev1" :environment "env1"))
               (r3 (kb:observe kb ctx-b :request "q3" :attempt "a1" :subject "res-b"
                               :predicate "earl:outcome" :object "earl:failed"
                               :source "f1" :revision "rev1" :environment "env1")))
           (assert (integerp (getf r1 :revision)))
           (assert (integerp (getf r2 :revision)))
           (assert (integerp (getf r3 :revision)))
           ;; Local user in proj-a sees both proj-a claims (not proj-b)
           (let ((lu (kb:lookup kb ctx-a-local :request "l1")))
             (assert (= (length (getf (getf lu :data) :claims)) 2)))
           ;; Model provider in proj-a ONLY sees provider-disclosable claim
           (let* ((lu (kb:lookup kb ctx-a-prov :request "l2"))
                  (claims (getf (getf lu :data) :claims)))
             (assert (= (length claims) 1))
             (assert (search "res-public" (getf (first claims) :subject))))
           ;; Aggregates (kb:status) respect visibility too
           (assert (= 2 (getf (getf (kb:status kb ctx-a-local :request "s1") :data) :claims-count)))
           (assert (= 1 (getf (getf (kb:status kb ctx-a-prov  :request "s2") :data) :claims-count)))
           (assert (= 1 (getf (getf (kb:status kb ctx-b       :request "s3") :data) :claims-count)))
           ;; Explain shows conclusion by default and expands premises/disputes on request
           (let* ((cid (getf (getf r2 :data) :claim))
                  (ex0 (kb:explain kb ctx-a-pub :request "e0" :claim cid :expand nil))
                  (ex1 (kb:explain kb ctx-a-pub :request "e1" :claim cid :expand t))
                  (exb (kb:explain kb ctx-b     :request "eb" :claim cid)))
             (assert (not (getf (getf ex0 :data) :expanded)))
             (assert (getf (getf ex1 :data) :expanded))
             (assert (eq :invalid (getf (getf exb :error) :code)))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dir) :validate t)))))

(defun test-dedup-conflict-cursor-restart-and-backup ()
  (let* ((dir (format nil "/tmp/cl-ag-kb-e2-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (bak (format nil "~a-bak" dir))
         (restored (format nil "~a-restored" dir))
         (ctx (kb:make-client-context :actor "agent1" :project "p1" :provider-disclosable t)))
    (unwind-protect
         (let ((kb (kb:open-service dir :use-vg nil)))
           (let* ((r1 (kb:handle-request kb (obs-sexp "q1" "res1" "earl:outcome" "earl:failed") ctx))
                  (r1-dup (kb:handle-request kb (obs-sexp "q1" "res1" "earl:outcome" "earl:failed") ctx))
                  (r1-bad (kb:handle-request kb (obs-sexp "q1" "res1" "earl:outcome" "earl:passed") ctx))
                  (r2 (kb:handle-request kb (obs-sexp "q2" "res2" "earl:outcome" "earl:passed") ctx))
                  (c2-id (getf (getf r2 :data) :claim))
                  (r3 (kb:retract kb ctx :request "q3" :claim c2-id :reason "stale")))
             (assert (= (getf r1 :revision) (getf r1-dup :revision)))
             (assert (string= (getf (getf r1 :data) :claim) (getf (getf r1-dup :data) :claim)))
             (assert (eq :conflict (getf (getf r1-bad :error) :code)))
             (assert (= (getf r2 :revision) (1+ (getf r1 :revision))))
             (assert (= (getf r3 :revision) (1+ (getf r2 :revision))))
             ;; Paginate changes with limit=1 across observe, observe, retract -> zero gaps
             (let* ((p1 (kb:changes kb ctx :request "ch1" :since 0 :limit 1))
                    (cur1 (getf (getf p1 :data) :next-cursor))
                    (p2 (kb:changes kb ctx :request "ch2" :since cur1 :limit 1))
                    (cur2 (getf (getf p2 :data) :next-cursor))
                    (p3 (kb:changes kb ctx :request "ch3" :since cur2 :limit 1)))
               (assert (= 1 (getf (first (getf (getf p1 :data) :events)) :seq)))
               (assert (= 2 (getf (first (getf (getf p2 :data) :events)) :seq)))
               (assert (= 3 (getf (first (getf (getf p3 :data) :events)) :seq)))
               (assert (eq :retract (getf (first (getf (getf p3 :data) :events)) :op)))))
           (kb:backup kb bak)
           (kb:close-service kb)
           ;; Reopen same store -> dedup & seq persist cleanly across restart
           (let ((kb2 (kb:open-service dir :use-vg nil)))
             (unwind-protect
                  (let* ((r-again (kb:handle-request kb2 (obs-sexp "q1" "res1" "earl:outcome" "earl:failed") ctx))
                         (r4 (kb:handle-request kb2 (obs-sexp "q4" "res4" "earl:outcome" "earl:passed") ctx)))
                    (assert (= 1 (getf r-again :revision)))
                    (assert (= 4 (getf r4 :revision)))
                    (kb:expire-history-before kb2 2)
                    (let ((exp (kb:changes kb2 ctx :request "che" :since 0)))
                      (assert (eq :cursor-expired (getf (getf exp :error) :code)))
                      (assert (= 4 (getf (getf exp :data) :snapshot-seq)))
                      (assert (= 2 (length (getf (getf exp :data) :claims))))))
               (kb:close-service kb2)))
           ;; Restore from backup
           (let ((kb3 (kb:restore bak restored :use-vg nil)))
             (unwind-protect
                  (let ((st (kb:status kb3 ctx :request "sr")))
                    (assert (= 3 (getf (getf st :data) :seq)))
                    (assert (= 1 (getf (getf st :data) :claims-count))))
               (kb:close-service kb3))))
      (dolist (p (list dir bak restored))
        (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname p) :validate t))))))

(defun test-sexp-socket-claims-reports-and-offline-queue ()
  (let* ((dir (format nil "/tmp/cl-ag-kb-e3-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (qpath (format nil "~a/offline.sexp" dir))
         (kb (kb:open-service dir :use-vg nil))
         (ctx (kb:make-client-context :actor "worker1" :project "p1" :provider-disclosable t))
         (sock (kb:start-socket-server kb :default-context ctx)))
    (unwind-protect
         (progn
           ;; Claim work atomically over pure S-expression Unix domain socket
           (let* ((c1 (kb:socket-call
                       sock '(:v 1 :op :claim :request "cl1"
                              :data (:work-id "t1" :attempt "a1" :run "r1"
                                     :input-digest "dig1" :check "fixture-build"
                                     :run-budget (:calls 2 :usd 1.0)
                                     :budget (:reserve-calls 1 :reserve-usd 0.25)))))
                  (c2 (kb:socket-call
                       sock '(:v 1 :op :claim :request "cl2"
                              :data (:work-id "t1" :attempt "a2" :run "r1"))))
                  (c3 (kb:socket-call
                       sock '(:v 1 :op :claim :request "cl3"
                              :data (:work-id "t1" :attempt "a3" :run "r1" :replicate t))))
                  (bad-rep (kb:socket-call
                            sock '(:v 1 :op :report :request "rp0"
                                   :data (:attempt "a1" :expected-version 99 :status :completed))))
                  (ok-rep (kb:socket-call
                           sock '(:v 1 :op :report :request "rp1"
                                  :data (:attempt "a1" :expected-version 1 :status :completed
                                         :hypothesis-truth "refuted" :calls 1 :usd 0.1)))))
             (assert (string= "a1" (getf (getf c1 :data) :attempt)))
             (assert (eq :conflict (getf (getf c2 :error) :code)))
             (assert (string= "a3" (getf (getf c3 :data) :attempt)))
             (assert (eq :conflict (getf (getf bad-rep :error) :code)))
             (assert (string= "refuted" (getf (getf ok-rep :data) :hypothesis-truth))))
           ;; Offline queue: queues pure S-expressions, marks stale, blocks claim until flushed
           (let ((oq (kb:open-offline-queue qpath)))
             (let ((q-obs (kb:client-request nil (obs-sexp "oq1" "offline-res" "earl:outcome" "earl:failed")
                                             ctx :offline-queue oq))
                   (q-clm (kb:client-request nil '(:v 1 :op :claim :request "oq2" :data (:work-id "t2"))
                                             ctx :offline-queue oq)))
               (assert (getf q-obs :queued))
               (assert (getf q-obs :stale))
               (assert (eq :unavailable (getf (getf q-clm :error) :code)))
               (assert (getf q-clm :stale)))
             (assert (= 1 (kb:flush-offline-queue oq sock ctx)))
             (assert (not (kb:queue-stale-p oq)))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dir) :validate t)))))

(defun pick-free-tcp-port ()
  (let ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (unwind-protect
         (progn
           (setf (sb-bsd-sockets:sockopt-reuse-address sock) t)
           (sb-bsd-sockets:socket-bind sock #(127 0 0 1) 0)
           (nth-value 1 (sb-bsd-sockets:socket-name sock)))
      (ignore-errors (sb-bsd-sockets:socket-close sock)))))

(defun test-vg-peer-replication-and-zero-state-sexp ()
  "Live two-process TCP VivaceGraph wire-v2 peer replication test (:hub <-> :device).
Verifies bidirectional merge of claims, events, dedup, attempts, proposals, cross-host
dispute detection, reopen durability, and ZERO state.sexp files on disk."
  (let* ((port (pick-free-tcp-port))
         (hub-dir (format nil "/tmp/cl-ag-kb-hub-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (dev-dir (format nil "/tmp/cl-ag-kb-dev-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (hub (kb:open-service hub-dir
                               :domain "default"
                               :peer-role :hub
                               :origin-name "pg-hub"
                               :replication-port port
                               :replication-key "kb-repl-secret"
                               :peers '("pf-dev"))))
    (unwind-protect
         (let ((ctx-hub (kb:make-client-context :actor "pg-agent" :project "p1" :domain "default")))
           ;; Verify ZERO state.sexp exists on disk — 100% VivaceGraph storage!
           (assert (null (probe-file (format nil "~a/state.sexp" hub-dir))))
           ;; Hub writes claim (passing), proposal, and attempt
           (let ((h-obs (kb:observe hub ctx-hub :request "h-obs1"
                                    :subject "t-sync"
                                    :predicate "earl:outcome" :object "earl:passed"
                                    :source "pg" :revision "rev-1" :environment "aarch64"
                                    :at "2026-12-20T00:00:00Z"))
                 (h-prop (kb:propose hub ctx-hub :request "h-prop1"
                                     :kind "plan" :payload '(:title "Hub Plan")))
                 (h-clm (kb:claim hub ctx-hub :request "h-clm1" :work-id "hub-work-1")))
             (assert (null (getf h-obs :error)))
             (assert (null (getf h-prop :error)))
             (assert (null (getf h-clm :error))))
           ;; Run :device peer in a SEPARATE SBCL process (exact production host-to-host model!)
           (let* ((dev-script
                    (format nil "(progn
  (let* ((dev (cl-ag-kb:open-service ~s
                                     :domain \"default\"
                                     :peer-role :device
                                     :origin-name \"pf-dev\"
                                     :peer-host \"127.0.0.1\"
                                     :replication-port ~d
                                     :replication-key \"kb-repl-secret\"))
         (ctx (cl-ag-kb:make-client-context :actor \"pf-agent\" :project \"p1\" :domain \"default\")))
    (unwind-protect
         (progn
           (assert (null (probe-file (format nil \"~~a/state.sexp\" ~s))))
           (assert (null (getf (cl-ag-kb:observe dev ctx :request \"d-obs1\"
                                                 :subject \"t-sync\"
                                                 :predicate \"earl:outcome\" :object \"earl:failed\"
                                                 :source \"pf\" :revision \"rev-1\" :environment \"aarch64\"
                                                 :at \"2026-12-20T00:01:00Z\") :error)))
           (assert (null (getf (cl-ag-kb:observe dev ctx :request \"d-obs2\"
                                                 :subject \"pf-only\"
                                                 :predicate \"rdfs:comment\" :object \"from-x86\"
                                                 :source \"pf\" :revision \"rev-1\" :environment \"x86_64\"
                                                 :at \"2026-12-20T00:02:00Z\") :error)))
           (assert (null (getf (cl-ag-kb:claim dev ctx :request \"d-clm1\" :work-id \"dev-work-1\") :error)))
           ;; Live bidirectional TCP peer-sync!
           (let ((sync-res (cl-ag-kb:sync-with-hub dev)))
             (assert (getf sync-res :synced)))
           ;; Verify device now holds ALL 3 claims, BOTH attempts, hub proposal, AND dispute witness!
           (let ((st (getf (cl-ag-kb:status dev ctx :request \"st-dev\") :data)))
             (assert (= 3 (getf st :claims-count)))
             (assert (>= (getf st :disputes-count) 1))
             (assert (= 2 (hash-table-count (cl-ag-kb::service-attempts dev))))
             (assert (= 1 (hash-table-count (cl-ag-kb::service-proposals dev))))))
      (cl-ag-kb:close-service dev)))
  ;; Reopen device purely from VivaceGraph on disk and verify durability
  (let ((reopened (cl-ag-kb:open-service ~s :domain \"default\"))
        (ctx (cl-ag-kb:make-client-context :actor \"pf-agent\" :project \"p1\" :domain \"default\")))
    (unwind-protect
         (let ((st (getf (cl-ag-kb:status reopened ctx :request \"st-reopen\") :data)))
           (assert (= 3 (getf st :claims-count)))
           (assert (>= (getf st :disputes-count) 1))
           (assert (= 2 (hash-table-count (cl-ag-kb::service-attempts reopened))))
           (assert (null (probe-file (format nil \"~~a/state.sexp\" ~s)))))
      (cl-ag-kb:close-service reopened)))
  (format t \"DEVICE-SYNC-OK~~%%\")
  (sb-ext:exit :code 0))"
                            dev-dir port dev-dir dev-dir dev-dir))
                  (sbcl-bin (or (sb-ext:posix-getenv "SBCL_BIN")
                                (namestring sb-ext:*runtime-pathname*))))
             (multiple-value-bind (out err code)
                 (uiop:run-program (list sbcl-bin "--noinform" "--no-sysinit" "--no-userinit"
                                         "--non-interactive"
                                         "--eval" "(require :asdf)"
                                         "--eval" "(push (uiop:getcwd) asdf:*central-registry*)"
                                         "--eval" "(asdf:load-system :cl-ag)"
                                         "--eval" dev-script)
                                   :output :string :error-output :string :ignore-error-status t)
               (unless (and (zerop code) (search "DEVICE-SYNC-OK" out))
                 (error "Device peer sync failed (code=~d):~%OUT:~a~%ERR:~a" code out err))))
           ;; Refresh hub caches from its VivaceGraph store — verify hub received ALL device writes!
           (kb:refresh-from-vg hub)
           (let* ((st (getf (kb:status hub ctx-hub :request "st-hub-after") :data))
                  (lk (getf (kb:lookup hub ctx-hub :request "lk-hub-after"
                                       :subject (getf (cl-ag:make-entity-ref "pf-only" :project "p1") :iri))
                            :data)))
             (assert (= 3 (getf st :claims-count)))
             (assert (>= (getf st :disputes-count) 1))
             (assert (= 1 (length (getf lk :claims))))
             (assert (= 2 (hash-table-count (kb::service-attempts hub))))
             (assert (= 1 (hash-table-count (kb::service-proposals hub))))
             (assert (null (probe-file (format nil "~a/state.sexp" hub-dir)))))
           ;; Hub write after sync must NOT delete the device's :meta record, AND a soft-deleted
           ;; tombstone on the hub must resurrect cleanly when the device pushes a subsequent update.
           (let* ((dev-origin-tag (kb::peer-origin-tag (kb::make-peer-origin-id "pf-dev")))
                  (dev-meta-ck (cons :meta (format nil "meta-~a" dev-origin-tag))))
             (assert (gethash dev-meta-ck (kb::service-vg-records hub)))
             (assert (null (getf (kb:observe hub ctx-hub :request "h-obs-post"
                                             :subject "hub-after-sync"
                                             :predicate "rdfs:comment" :object "preserve-peer-meta"
                                             :source "hub" :revision "rev-2" :environment "linux")
                                 :error)))
             (let* ((vid (car (gethash dev-meta-ck (kb::service-vg-records hub))))
                    (v (and vid (funcall (find-symbol "LOOKUP-VERTEX" :graph-db)
                                         vid :graph (kb::service-vg-graph hub)))))
               (assert (and v (not (funcall (find-symbol "DELETED-P" :graph-db) v))))
               ;; Explicitly soft-delete dev's meta vertex on the hub to exercise VivaceGraph
               ;; tombstone resurrection during peer push re-homing.
               (kb::vg-call-with-tx (kb::service-vg-graph hub)
                                    (lambda ()
                                      (funcall (find-symbol "DELETE-VERTEX" :graph-db)
                                               v :graph (kb::service-vg-graph hub))))))
           (let* ((dev-script-2
                    (format nil
                            "(progn
  (let ((dev (cl-ag-kb:open-service ~s :domain \"default\"
                                    :peer-role :device :origin-name \"pf-dev\"
                                    :peer-host \"127.0.0.1\" :replication-port ~d
                                    :replication-key \"kb-repl-secret\"))
        (ctx (cl-ag-kb:make-client-context :actor \"pf-agent\" :project \"p1\" :domain \"default\" :provider-disclosable t)))
    (unwind-protect
         (progn
           (assert (null (getf (cl-ag-kb:observe dev ctx :request \"d-obs3\"
                                                 :subject \"pf-after-tombstone\"
                                                 :predicate \"rdfs:comment\" :object \"resurrected-ok\"
                                                 :source \"pf\" :revision \"rev-2\" :environment \"x86_64\"
                                                 :at \"2026-12-20T00:03:00Z\") :error)))
           (let ((sync-res (cl-ag-kb:sync-with-hub dev)))
             (assert (getf sync-res :synced))))
      (cl-ag-kb:close-service dev)))
  (format t \"DEVICE-SYNC-2-OK~~%%\")
  (sb-ext:exit :code 0))"
                            dev-dir port))
                  (sbcl-bin (or (sb-ext:posix-getenv "SBCL_BIN")
                                (namestring sb-ext:*runtime-pathname*))))
             (multiple-value-bind (out err code)
                 (uiop:run-program (list sbcl-bin "--noinform" "--no-sysinit" "--no-userinit"
                                         "--non-interactive"
                                         "--eval" "(require :asdf)"
                                         "--eval" "(push (uiop:getcwd) asdf:*central-registry*)"
                                         "--eval" "(asdf:load-system :cl-ag)"
                                         "--eval" dev-script-2)
                                   :output :string :error-output :string :ignore-error-status t)
               (unless (and (zerop code) (search "DEVICE-SYNC-2-OK" out))
                 (error "Second device peer sync (tombstone resurrection) failed (code=~d):~%OUT:~a~%ERR:~a" code out err))))
           (kb:refresh-from-vg hub)
           (let ((lk2 (getf (kb:lookup hub ctx-hub :request "lk-hub-after-2"
                                       :subject (getf (cl-ag:make-entity-ref "pf-after-tombstone" :project "p1") :iri))
                            :data)))
             (assert (= 1 (length (getf lk2 :claims))))))
      (kb:close-service hub)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname hub-dir) :validate t))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname dev-dir) :validate t)))))

(defun test-retract-prunes-disputes-and-hub-validation-and-concurrent-restore ()
  "Regression tests for pf self-test bugs:
1. Retracting conflicting earl:outcome claims prunes stale disputes in memory and after reopen.
2. open-service validates :replication-port/:replication-key/:peer-host upfront and close-service stops peer replication cleanly.
3. backup + restore succeeds while another KB service is still open in the same image (no store-id collision)."
  (let* ((root (format nil "/tmp/cl-ag-kb-reg-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (dir1 (format nil "~a/kb1" root))
         (bak  (format nil "~a/bak" root))
         (dir2 (format nil "~a/kb2-restored" root))
         (dir3 (format nil "~a/kb3-hub" root))
         (ctx (kb:make-client-context :actor "tester" :project "p1" :domain "default" :provider-disclosable t)))
    (unwind-protect
         (progn
           (assert (handler-case
                       (progn (kb:open-service dir3 :peer-role :hub :origin-name "hub-bad") nil)
                     (cl-ag:contract-error () t)))
           (assert (handler-case
                       (progn (kb:open-service dir3 :peer-role :hub :origin-name "hub-bad" :replication-port 17777) nil)
                     (cl-ag:contract-error () t)))
           (assert (handler-case
                       (progn (kb:open-service dir3 :peer-role :device :origin-name "dev-bad"
                                               :replication-port 17777 :replication-key "k") nil)
                     (cl-ag:contract-error () t)))
           (let* ((port (pick-free-tcp-port))
                  (hub (kb:open-service dir3 :peer-role :hub :origin-name "hub-ok"
                                        :replication-port port :replication-key "secret")))
             (kb:close-service hub))
           (let ((kb1 (kb:open-service dir1 :domain "default")))
             (unwind-protect
                  (let* ((r1 (kb:observe kb1 ctx :request "d1" :subject "urn:test:item"
                                         :predicate "earl:outcome" :object "earl:passed"
                                         :source "t" :revision "r1" :environment "e1"))
                         (r2 (kb:observe kb1 ctx :request "d2" :subject "urn:test:item"
                                         :predicate "earl:outcome" :object "earl:failed"
                                         :source "t" :revision "r1" :environment "e1"))
                         (c1 (getf (getf r1 :data) :claim))
                         (c2 (getf (getf r2 :data) :claim)))
                    (assert (= 1 (getf (getf (kb:status kb1 ctx :request "st-disp") :data) :disputes-count)))
                    (kb:backup kb1 bak)
                    (let ((kb2 (kb:restore bak dir2 :domain "default")))
                      (unwind-protect
                           (let ((st2 (getf (kb:status kb2 ctx :request "st2") :data)))
                             (assert (= 2 (getf st2 :claims-count)))
                             (assert (= 1 (getf st2 :disputes-count))))
                        (kb:close-service kb2)))
                    (kb:retract kb1 ctx :request "ret-c2" :claim c2 :reason "resolved")
                    (assert (= 0 (getf (getf (kb:status kb1 ctx :request "st-after-1") :data) :disputes-count)))
                    (kb:retract kb1 ctx :request "ret-c1" :claim c1 :reason "cleanup")
                    (assert (= 0 (getf (getf (kb:status kb1 ctx :request "st-after-2") :data) :disputes-count))))
               (kb:close-service kb1)))
           (let ((kb1-re (kb:open-service dir1 :domain "default")))
             (unwind-protect
                  (assert (= 0 (getf (getf (kb:status kb1-re ctx :request "st-reopen") :data) :disputes-count)))
               (kb:close-service kb1-re))))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-dirty-recovery-and-exclusive-store-lock ()
  "Verify open-service holds kb.lock across processes, refuses concurrent live holders, and
automatically clears stale .dirty markers for VivaceGraph crash recovery."
  (let* ((root (format nil "/tmp/cl-ag-kb-dirty-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (dir (format nil "~a/kb" root))
         (dirty (format nil "~a/vg-db/.dirty" dir))
         (ctx (kb:make-client-context :actor "tester" :project "p1" :domain "default" :provider-disclosable t))
         (sbcl-bin (or (sb-ext:posix-getenv "SBCL_BIN")
                       (namestring sb-ext:*runtime-pathname*))))
    (unwind-protect
         (progn
           (let ((kb (kb:open-service dir :domain "default")))
             (unwind-protect
                  (progn
                    (assert (probe-file dirty))
                    (assert (probe-file (format nil "~a/kb.lock" dir)))
                    (assert (null (getf (kb:observe kb ctx :request "obs-1"
                                                    :subject "urn:test:dirty"
                                                    :predicate "earl:outcome" :object "earl:passed"
                                                    :source "t" :revision "r1" :environment "e1")
                                        :error)))
                    (multiple-value-bind (out err code)
                        (uiop:run-program
                         (list sbcl-bin "--noinform" "--no-sysinit" "--no-userinit" "--non-interactive"
                               "--eval" "(require :asdf)"
                               "--eval" "(push (uiop:getcwd) asdf:*central-registry*)"
                               "--eval" "(asdf:load-system :cl-ag)"
                               "--eval" (format nil "(handler-case (progn (cl-ag-kb:open-service ~s :domain \"default\") (sb-ext:exit :code 2)) (cl-ag:contract-error (c) (assert (eq :conflict (cl-ag::contract-error-code c))) (format t \"LOCKED-OK~~%%\") (sb-ext:exit :code 0)))" dir))
                         :output :string :error-output :string :ignore-error-status t)
                      (unless (and (zerop code) (search "LOCKED-OK" out))
                        (error "Expected :conflict lock refusal (code=~d):~%OUT:~a~%ERR:~a" code out err))))
               (kb:close-service kb)))
           (assert (null (probe-file dirty)))
           (with-open-file (out dirty :direction :output :if-exists :supersede)
             (write-string "stale-crash-marker" out))
           (assert (probe-file dirty))
           (let ((recovered (kb:open-service dir :domain "default")))
             (unwind-protect
                  (let ((st (getf (kb:status recovered ctx :request "st-rec") :data)))
                    (assert (= 1 (getf st :claims-count)))
                    (assert (probe-file dirty)))
               (kb:close-service recovered)))
           (assert (null (probe-file dirty))))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun run-kb-tests ()
  (test-sexp-wire-safety-and-cross-lisp-interop)
  (test-two-projects-visibility-and-provider-disclosure)
  (test-dedup-conflict-cursor-restart-and-backup)
  (test-sexp-socket-claims-reports-and-offline-queue)
  (test-vg-peer-replication-and-zero-state-sexp)
  (test-retract-prunes-disputes-and-hub-validation-and-concurrent-restore)
  (test-dirty-recovery-and-exclusive-store-lock)
  (format t "PASS: all Ticket E S-expression KB service & VivaceGraph peer-replication checks.~%")
  t)

(run-kb-tests)
