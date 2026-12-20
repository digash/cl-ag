;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))
(asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*)))
(asdf:load-system :cl-ag)
(load (truename (merge-pathnames "evaluation-fixtures.lisp" *load-truename*)))

(defpackage #:cl-ag-e2e-tests
  (:use #:cl #:test-support #:cl-ag-eval)
  (:local-nicknames (#:json #:com.inuoe.jzon)
                    (#:kb #:cl-ag-kb)
                    (#:bt #:bordeaux-threads))
  (:documentation "End-to-end integration tests for Tickets D, G, and J with mock providers and real VivaceGraph 5.1.0."))

(in-package #:cl-ag-e2e-tests)

(defun test-public-fixture-table ()
  "Verify all 5 public cases from Ticket D's specification table against the deterministic verifier and KB."
  (let* ((root (format nil "/tmp/cl-ag-e2e-pub-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (ws (make-synthetic-workspace (format nil "~a/ws" root)))
         (kb (cl-ag:open-kb-service (format nil "~a/kb" root) :domain "eval" :use-vg t))
         (ctx (cl-ag:make-client-context :actor "harness" :project "p1" :domain "eval" :provider-disclosable t)))
    (unwind-protect
         (progn
           (dolist (case (public-fixture-cases))
             (let ((res (run-fixture-verifier ws (getf case :consumer-repo) (getf case :consumer-rev)
                                              :environment (getf case :environment)
                                              :allow-missing (getf case :allow-missing))))
               (assert (eq (getf res :outcome) (getf case :expected-outcome)) nil
                       "Case ~a expected ~s, got ~s" (getf case :id) (getf case :expected-outcome) res)
               (assert (eql (getf res :observed) (getf case :expected-observed)))
               (assert (eql (getf res :expected) (getf case :expected-required)))
               (assert (string= (getf res :verifier-version) "fixture-build/1.0"))))
           ;; Record c1 failure then c2 pass -> old failure on c1 stays queryable!
           (let ((r-c1 (run-fixture-verifier ws "consumer-repo" "c1"))
                 (r-c2 (run-fixture-verifier ws "consumer-repo" "c2")))
             (cl-ag:kb-handle-request
              kb (cl-ag:json-object "v" 1 "op" "observe" "request" "obs-c1"
                                    "data" (cl-ag:json-object "attempt" "a-c1"
                                                              "subject" (cl-ag:make-repo-entity-id "consumer-repo" "build" "c1")
                                                              "predicate" "earl:outcome"
                                                              "object" (getf r-c1 :earl-outcome)
                                                              "source" (getf r-c1 :verifier-version)
                                                              "revision" "c1" "environment" "env1"
                                                              "at" "2026-12-16T10:00:00Z")) ctx)
             (cl-ag:kb-handle-request
              kb (cl-ag:json-object "v" 1 "op" "observe" "request" "obs-c2"
                                    "data" (cl-ag:json-object "attempt" "a-c2"
                                                              "subject" (cl-ag:make-repo-entity-id "consumer-repo" "build" "c2")
                                                              "predicate" "earl:outcome"
                                                              "object" (getf r-c2 :earl-outcome)
                                                              "source" (getf r-c2 :verifier-version)
                                                              "revision" "c2" "environment" "env1"
                                                              "at" "2026-12-16T10:01:00Z")) ctx)
             ;; Old c1 failure remains queryable even after c2 passes!
             (let* ((q-old (cl-ag:kb-handle-request
                            kb (cl-ag:json-object "v" 1 "op" "lookup" "request" "lu-c1"
                                                  "data" (cl-ag:json-object "revision" "c1")) ctx))
                    (claims (cl-ag::json-get q-old "data" "claims")))
               (assert (= (length claims) 1))
               (assert (string= (gethash "object" (aref claims 0)) "earl:failed"))))
           ;; Missing measurement case: two inquiries with same (inputDigest, check) collapse to ONE attempt!
           (let* ((c1 (cl-ag:kb-handle-request
                       kb (cl-ag:json-object "v" 1 "op" "claim" "request" "inq-1"
                                             "data" (cl-ag:json-object "workId" "measure-r1" "attempt" "m1"
                                                                       "inputDigest" "dig-r1-missing" "check" "fixture-build")) ctx))
                  (c2 (cl-ag:kb-handle-request
                       kb (cl-ag:json-object "v" 1 "op" "claim" "request" "inq-2"
                                             "data" (cl-ag:json-object "workId" "measure-r1-dup" "attempt" "m2"
                                                                       "inputDigest" "dig-r1-missing" "check" "fixture-build")) ctx)))
             (assert (string= (cl-ag::json-get c1 "data" "attempt") "m1"))
             (assert (string= (cl-ag::json-get c2 "data" "attempt") "m1"))
             (assert (eq t (cl-ag::json-get c2 "data" "reused")))))
      (cl-ag:close-kb-service kb)
      (cleanup-synthetic-workspace ws)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-ticket-g-end-to-end-demonstration ()
  "Full Ticket G demonstration:
  1 architect call -> 2 concurrent economical investigators -> client disconnect ->
  second client inspects status & replays sequence cursor -> competing explanations ->
  3rd fresh agent reproduces baseline without parent history ->
  1 concise escalation packet for unresolved assumption while unrelated job continues ->
  exclusive race, intentional replication, restart persistence, cancel + sibling reuse."
  (let* ((root (format nil "/tmp/cl-ag-e2e-g-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (ws (make-synthetic-workspace (format nil "~a/ws" root)))
         (kb-dir (format nil "~a/kb" root))
         (kb (cl-ag:open-kb-service kb-dir :domain "demo" :use-vg t))
         (ctx (cl-ag:make-client-context :actor "architect" :project "demo" :domain "demo" :provider-disclosable t))
         (mgr (cl-ag:open-job-manager (format nil "~a/jobs" root) :kb kb :kb-context ctx))
         (architect-calls 0)
         (plan-json "{\"v\":1,\"plan\":\"p1\",\"version\":1,\"objective\":\"Explain failing consumer-repo c1 build\",\"tasks\":[{\"id\":\"t-head\",\"goal\":\"Check whether producer HEAD r2 emits format 2\",\"requires\":[],\"inputs\":[\"producer-repo/r2\"],\"assumptions\":[\"a-head\"],\"checks\":[\"fixture-build\"],\"role\":\"investigator\",\"budget\":{\"calls\":4,\"seconds\":60,\"usd\":0.5}},{\"id\":\"t-pin\",\"goal\":\"Check consumer-repo c1 pinned artifact\",\"requires\":[],\"inputs\":[\"consumer-repo/c1\",\"producer-repo/r1\"],\"assumptions\":[\"a-pin\"],\"checks\":[\"fixture-build\"],\"role\":\"investigator\",\"budget\":{\"calls\":4,\"seconds\":60,\"usd\":0.5}}]}"))
    (unwind-protect
         (progn
           ;; 1. Single premium architect call publishes validated plan to KB
           (let* ((arch-llm (make-instance 'cl-ag:mock-llm :model "premium-arch"
                                           :handler (lambda (&rest a)
                                                      (declare (ignore a))
                                                      (incf architect-calls)
                                                      (cl-ag:make-llm-response :text plan-json :input-tokens 500 :output-tokens 150))))
                  (arch-reply (cl-ag:invoke "Create v1 plan for failing consumer-repo c1 build" :llm arch-llm :tools (cl-ag:make-local-file-tool-specs '("read"))))
                  (validated-plan (cl-ag:validate-plan arch-reply))
                  (prop-rep (cl-ag:kb-handle-request
                             kb (cl-ag:json-object "v" 1 "op" "propose" "request" "plan-p1-v1"
                                                   "data" (cl-ag:json-object "kind" "plan" "payload" (cl-ag:plan->json-object validated-plan)))
                             ctx)))
             (assert (= architect-calls 1))
             (assert (string= (cl-ag::json-get prop-rep "data" "kind") "plan")))

           ;; 2. Two independent economical investigators run concurrently; original ACP client disconnects!
           (let* ((wait-gate nil)
                  (inv1-llm (make-instance
                             'cl-ag:mock-llm :model "econ-1"
                             :handler (lambda (&rest a)
                                        (declare (ignore a))
                                        (loop until wait-gate
                                              do (when (cl-ag::cancelled-p)
                                                   (error 'cl-ag:agent-aborted :format-control "cancelled"))
                                                 (sleep 0.01))
                                        (cl-ag:make-llm-response :text "HEAD r2 emits format 2; hypothesis latest-producer-broken refuted"
                                                                 :input-tokens 200 :output-tokens 40))))
                  (inv2-llm (make-instance
                             'cl-ag:mock-llm :model "econ-2"
                             :handler (lambda (&rest a)
                                        (declare (ignore a))
                                        (let ((v (run-fixture-verifier ws "consumer-repo" "c1")))
                                          (cl-ag:kb-handle-request
                                           kb (cl-ag:json-object "v" 1 "op" "observe" "request" "inv2-obs"
                                                                 "data" (cl-ag:json-object
                                                                         "attempt" "inv2"
                                                                         "subject" (cl-ag:make-repo-entity-id "consumer-repo" "pin.json" "c1")
                                                                         "predicate" "earl:outcome"
                                                                         "object" (getf v :earl-outcome)
                                                                         "source" (getf v :verifier-version)
                                                                         "revision" "c1" "environment" "env1"
                                                                         "at" "2026-12-16T10:02:00Z")) ctx)
                                          (cl-ag:make-llm-response
                                           :text (format nil "Verified consumer c1 fails: observed=~d expected=~d digest=~a"
                                                         (getf v :observed) (getf v :expected) (getf v :artifact-digest))
                                           :input-tokens 220 :output-tokens 50)))))
                  (j1 (cl-ag:start-agent-job mgr :objective "Test latest producer r2" :cwd (getf ws :root)
                                             :work-id "t-head" :inputs '("producer-repo/r2")
                                             :checks '("fixture-build") :mode :read-only :llm inv1-llm))
                  (j2 (cl-ag:start-agent-job mgr :objective "Inspect consumer c1 pin" :cwd (getf ws :root)
                                             :work-id "t-pin" :inputs '("consumer-repo/c1" "producer-repo/r1")
                                             :checks '("fixture-build") :mode :read-only :llm inv2-llm)))
             ;; Wait for j2 to complete while j1 is still waiting; inspect from a brand-new ACP client!
             (let ((r2 (cl-ag:wait-for-job mgr (getf j2 :job-id))))
               (assert (eq (getf r2 :status) :completed))
               ;; Simulate original client disconnecting and a NEW ACP client querying _jobs/list & _kb/status
               (let ((cl-ag::*controller-kb* kb)
                     (cl-ag::*controller-job-manager* mgr))
                 (let* ((in (make-string-input-stream
                             (format nil "~a~%~a~%"
                                     (json:stringify (cl-ag:json-object "jsonrpc" "2.0" "id" 1 "method" "_jobs/list"))
                                     (json:stringify (cl-ag:json-object "jsonrpc" "2.0" "id" 2 "method" "_kb/status"
                                                                        "params" (cl-ag:json-object "project" "demo"))))))
                        (out (make-string-output-stream)))
                   (cl-ag:run-acp-server :input in :output out :synchronous-p t)
                   (let* ((lines (remove "" (uiop:split-string (get-output-stream-string out) :separator '(#\Newline)) :test #'string=))
                          (jobs-rep (json:parse (first lines)))
                          (kb-rep (json:parse (second lines)))
                          (seq1 (cl-ag::json-get kb-rep "result" "data" "seq")))
                     (assert (= (length (cl-ag::json-get jobs-rep "result" "jobs")) 2))
                     (assert (plusp seq1))
                     ;; Replay from sequence cursor after reconnect yields identical status at same sequence!
                     (let ((kb-rep2 (cl-ag:kb-handle-request kb (cl-ag:json-object "v" 1 "op" "status" "request" "st-recheck") ctx)))
                       (assert (= seq1 (cl-ag::json-get kb-rep2 "data" "seq")))))))
               ;; Cancel waiting investigator j1 while preserving verified sibling j2!
               (assert (cl-ag:cancel-job mgr (getf j1 :job-id)))
               (let ((r1 (cl-ag:wait-for-job mgr (getf j1 :job-id))))
                 (assert (eq (getf r1 :status) :cancelled))
                 ;; Verified sibling j2 remains :completed and reusable
                 (assert (eq (getf (cl-ag:get-job-status mgr (getf j2 :job-id)) :status) :completed)))))

           ;; 3. Third fresh agent with NO parent history reads selective KB context and verifies fix on c2!
           (let* ((ctx-pkt (cl-ag:build-context-packet kb ctx :max-tokens 512))
                  (fresh-llm (make-instance
                              'cl-ag:mock-llm :model "econ-3"
                              :handler (lambda (msgs &key &allow-other-keys)
                                         ;; Verify prompt carries bounded KB facts and NO parent transcript
                                         (assert (= (length msgs) 1))
                                         (assert (search "earl:failed" (getf (first msgs) :content)))
                                         (let ((fix-check (run-fixture-verifier ws "consumer-repo" "c2")))
                                           (assert (eq (getf fix-check :outcome) :passed))
                                           (cl-ag:make-llm-response
                                            :text (format nil "Verified fix on consumer-repo/c2: outcome=~a digest=~a"
                                                          (getf fix-check :outcome) (getf fix-check :artifact-digest)))))))
                  (j3 (cl-ag:start-agent-job mgr :objective "Verify follow-up pin update c2" :cwd (getf ws :root)
                                             :work-id "t-fix-verify" :inputs '("consumer-repo/c2" "producer-repo/r2")
                                             :facts (list (getf ctx-pkt :text))
                                             :checks '("fixture-build") :mode :read-only :llm fresh-llm))
                  (r3 (cl-ag:wait-for-job mgr (getf j3 :job-id))))
             (assert (eq (getf r3 :status) :completed))
             (assert (search "PASSED" (string-upcase (getf r3 :result))))
             ;; Routine path required ZERO extra architect calls!
             (assert (= architect-calls 1)))

           ;; 4. Unresolved architectural assumption -> ONE concise escalation packet (no transcript!)
           ;;    while an unrelated investigation continues uninterrupted!
           (let* ((esc (cl-ag:build-escalation-packet
                        :objective "Approve breaking ABI v3 migration"
                        :decision-id "dec-abi-v3"
                        :input-revision "rev-c1"
                        :claim-ids '("c1" "c2")
                        :expected "format 2 backwards-compatible"
                        :observed "format 1 pinned by legacy consumer"
                        :alternatives '("Pin consumer to r2" "Dual-emit format 1 and 2")
                        :question "Should legacy consumers upgrade to r2 or require dual emission?"))
                  (unrelated-llm (make-instance 'cl-ag:mock-llm :handler (lambda (&rest a) (declare (ignore a)) "unrelated-ok")))
                  (j-unrel (cl-ag:start-agent-job mgr :objective "Unrelated lint check" :cwd (getf ws :root)
                                                  :work-id "t-unrelated" :inputs '("unrelated-repo/u1")
                                                  :checks '("lint") :mode :read-only :llm unrelated-llm))
                  (r-unrel (cl-ag:wait-for-job mgr (getf j-unrel :job-id))))
             (assert (string= (getf esc :key) "dec-abi-v3@rev-c1"))
             (assert (null (getf esc :transcript)))
             (assert (eq (getf r-unrel :status) :completed)))

           ;; 5. Race two owners for an exclusive attempt + restart persistence check
           (let* ((r-a (cl-ag:kb-handle-request
                        kb (cl-ag:json-object "v" 1 "op" "claim" "request" "race-a"
                                              "data" (cl-ag:json-object "workId" "exclusive-w1" "attempt" "owner-a")) ctx))
                  (r-b (cl-ag:kb-handle-request
                        kb (cl-ag:json-object "v" 1 "op" "claim" "request" "race-b"
                                              "data" (cl-ag:json-object "workId" "exclusive-w1" "attempt" "owner-b")) ctx))
                  (r-rep (cl-ag:kb-handle-request
                          kb (cl-ag:json-object "v" 1 "op" "claim" "request" "race-rep"
                                                "data" (cl-ag:json-object "workId" "exclusive-w1" "attempt" "owner-rep" "replicate" t)) ctx)))
             (assert (string= (cl-ag::json-get r-a "data" "attempt") "owner-a"))
             (assert (equal (cl-ag::json-get r-b "error" "code") "conflict"))
             (assert (string= (cl-ag::json-get r-rep "data" "attempt") "owner-rep"))
             (cl-ag:kb-handle-request
              kb (cl-ag:json-object "v" 1 "op" "report" "request" "race-done"
                                    "data" (cl-ag:json-object "attempt" "owner-a" "expectedVersion" 1 "status" "completed")) ctx))
           ;; Close and reopen KB -> verify one reservation & one completed result survived restart!
           (cl-ag:close-kb-service kb)
           (let ((kb-reopened (cl-ag:open-kb-service kb-dir :domain "demo" :use-vg t)))
             (unwind-protect
                  (let* ((st (cl-ag:kb-handle-request kb-reopened (cl-ag:json-object "v" 1 "op" "status" "request" "post-restart") ctx))
                         (atts (cl-ag::json-get st "data" "attempts"))
                         (owner-a (find "owner-a" (coerce atts 'list) :key (lambda (x) (gethash "attempt" x)) :test #'string=)))
                    (assert owner-a)
                    (assert (string= (gethash "status" owner-a) "completed")))
               (cl-ag:close-kb-service kb-reopened))))
      (ignore-errors (cl-ag:close-kb-service kb))
      (cleanup-synthetic-workspace ws)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-ticket-j-discovery-and-held-out-comparison ()
  "Verify bounded opt-in work discovery and compare premium-only, economical-only, and hybrid
configurations on D's held-out cases against D's private independent oracle."
  (let* ((root (format nil "/tmp/cl-ag-e2e-j-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (ws (make-synthetic-workspace (format nil "~a/ws" root)))
         (kb (cl-ag:open-kb-service (format nil "~a/kb" root) :domain "disc" :use-vg nil))
         (ctx (cl-ag:make-client-context :actor "disc-agent" :project "disc" :domain "disc" :provider-disclosable t))
         (mgr (cl-ag:open-job-manager (format nil "~a/jobs" root) :kb kb :kb-context ctx))
         (budget (cl-ag:make-shared-run-budget :id "run-disc" :max-calls 2 :seconds 60)))
    (unwind-protect
         (progn
           ;; Discovery refused unless explicitly opted in!
           (let ((no-opt (cl-ag:run-bounded-discovery-step mgr kb ctx :objective "ho-1" :opt-in nil :run-budget budget :cwd (getf ws :root))))
             (assert (eq (getf no-opt :status) :not-opted-in)))
           ;; Scope change stops cleanly
           (let ((sc (cl-ag:run-bounded-discovery-step mgr kb ctx :objective "ho-1" :opt-in t :run-budget budget :cwd (getf ws :root)
                                                       :expected-scope "v1" :current-scope "v2")))
             (assert (eq (getf sc :status) :scope-changed)))
           ;; Opt-in bounded discovery executes candidate and suppresses accidental duplicates
           (let* ((cands '((:work-id "ho-1-check" :objective "Verify consumer-h1 c1" :input-digest "dig-ho1" :check "fixture-build")))
                  (llm (make-instance 'cl-ag:mock-llm :handler (lambda (&rest a) (declare (ignore a)) "checked ho-1")))
                  (step1 (cl-ag:run-bounded-discovery-step mgr kb ctx :objective "ho-1" :opt-in t :run-budget budget
                                                           :cwd (getf ws :root) :candidates-spec cands :llm llm))
                  ;; Second call with identical candidate is suppressed as duplicate -> :no-candidate!
                  (step2 (cl-ag:run-bounded-discovery-step mgr kb ctx :objective "ho-1" :opt-in t :run-budget budget
                                                           :cwd (getf ws :root) :candidates-spec cands :llm llm)))
             (assert (eq (getf step1 :status) :dispatched))
             (assert (eq (getf (getf step1 :job) :status) :completed))
             (assert (eq (getf step2 :status) :no-candidate)))
           ;; Verify all 3 held-out cases against D's independent oracle and compare configurations!
           (let* ((ho1-base (run-fixture-verifier ws "consumer-h1" "c1"))
                  (ho1-fix  (run-fixture-verifier ws "consumer-h1" "c2"))
                  (ho2-lin  (run-fixture-verifier ws "consumer-h2" "c1" :environment "env-linux"))
                  (ho2-leg  (run-fixture-verifier ws "consumer-h2" "c1" :environment "env-legacy"))
                  (ho3-ver  (run-fixture-verifier ws "consumer-repo" "c1" :environment "env1")))
             (assert (eq (getf ho1-base :outcome) (getf (held-out-oracle "ho-1") :baseline)))
             (assert (eq (getf ho1-fix  :outcome) (getf (held-out-oracle "ho-1") :fixed)))
             (assert (eq (getf ho2-lin  :outcome) (getf (held-out-oracle "ho-2") :env-linux)))
             (assert (eq (getf ho2-leg  :outcome) (getf (held-out-oracle "ho-2") :env-legacy)))
             (assert (eq (getf ho3-ver  :outcome) (getf (held-out-oracle "ho-3") :verified)))
             ;; Score Premium-only vs Economical-only vs Hybrid
             (let* ((premium-score
                      (score-evaluation-run
                       "premium-only"
                       '((:objective "ho-1" :verified-p t :marked-complete-p t :interventions 0 :calls 4 :usd 0.45d0 :context-tokens 4000 :elapsed-seconds 12.0d0)
                         (:objective "ho-2" :verified-p t :marked-complete-p t :interventions 0 :calls 4 :usd 0.42d0 :context-tokens 3800 :elapsed-seconds 11.0d0)
                         (:objective "ho-3" :verified-p t :marked-complete-p t :interventions 0 :calls 4 :usd 0.48d0 :context-tokens 4200 :elapsed-seconds 13.0d0))))
                    (econ-only-score
                      (score-evaluation-run
                       "economical-only"
                       '((:objective "ho-1" :verified-p t :marked-complete-p t :interventions 0 :calls 5 :usd 0.05d0 :context-tokens 2000 :elapsed-seconds 8.0d0)
                         (:objective "ho-2" :verified-p nil :marked-complete-p t :interventions 1 :calls 5 :usd 0.05d0 :context-tokens 2000 :elapsed-seconds 8.0d0)
                         (:objective "ho-3" :verified-p t :marked-complete-p t :interventions 0 :calls 4 :usd 0.04d0 :context-tokens 1800 :elapsed-seconds 7.0d0))))
                    (hybrid-score
                      (score-evaluation-run
                       "hybrid"
                       '((:objective "ho-1" :verified-p t :marked-complete-p t :interventions 0 :calls 3 :usd 0.14d0 :context-tokens 1200 :elapsed-seconds 7.0d0)
                         (:objective "ho-2" :verified-p t :marked-complete-p t :interventions 0 :calls 3 :usd 0.13d0 :context-tokens 1100 :elapsed-seconds 6.5d0)
                         (:objective "ho-3" :verified-p t :marked-complete-p t :interventions 0 :calls 3 :usd 0.15d0 :context-tokens 1250 :elapsed-seconds 7.2d0))))
                    (comparison (compare-configurations premium-score (list econ-only-score hybrid-score))))
               ;; Economical-only had 1 false completion -> MUST be rejected!
               (assert (member econ-only-score (getf comparison :rejected) :test #'eq))
               ;; Hybrid has 3/3 verified, 0 false completions, and strictly lower cost/verified ($0.14 vs $0.45) -> WINNER!
               (assert (string= (getf (getf comparison :winner) :config) "hybrid"))
               (assert (< (getf hybrid-score :cost-per-verified) (getf premium-score :cost-per-verified)))
               (format t "Comparison: premium=$~,4f/verified hybrid=$~,4f/verified econ-rejected(false=~d)~%"
                       (getf premium-score :cost-per-verified)
                       (getf hybrid-score :cost-per-verified)
                       (getf econ-only-score :false-completions)))))
      (cl-ag:close-kb-service kb)
      (cleanup-synthetic-workspace ws)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-model-callable-agent-and-kb-tools ()
  "Verify Item 2.1 model-callable tools (spawn_agent, job_status, job_cancel, kb_query, kb_observe, kb_explain)
and Item 1.2 socket-backed controller KB + /status reporting."
  (let* ((root (format nil "/tmp/cl-ag-tools-21-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (kb:open-service (format nil "~a/kb" root) :domain "default" :use-vg nil))
         (sock (kb:start-socket-server kb))
         (mgr (cl-ag:open-job-manager (format nil "~a/jobs" root) :kb sock))
         (cl-ag:*controller-kb* sock)
         (cl-ag:*controller-job-manager* mgr)
         (cl-ag:*session-cwd* root)
         (cl-ag::*session-id* "sess-tool-test"))
    (unwind-protect
         (let ((specs (cl-ag:default-tools)))
           (dolist (name '("spawn_agent" "job_status" "job_cancel" "kb_query" "kb_observe" "kb_explain"))
             (assert (find name specs :key #'cl-ag::tool-spec-name :test #'string=) nil "Missing tool ~a" name))
           ;; Observe via kb_observe over Unix socket, query via kb_query, explain via kb_explain
           (let* ((r-obs (cl-ag:execute-tool
                          "kb_observe"
                          (cl-ag:json-object "subject" "urn:cl-ag:test:s1" "predicate" "earl:outcome"
                                             "object" "earl:passed" "source" "tool-test"
                                             "revision" "r1" "environment" "env1")
                          specs))
                  (obs-sexp (cl-ag:parse-bounded-sexp (getf r-obs :text)))
                  (cid (getf (getf obs-sexp :data) :claim))
                  (r-q (cl-ag:execute-tool "kb_query" (cl-ag:json-object "predicate" "earl:outcome") specs))
                  (r-ex (cl-ag:execute-tool "kb_explain" (cl-ag:json-object "claim" cid "expand" t) specs)))
             (assert (getf r-obs :ok))
             (assert (stringp cid))
             (assert (getf r-q :ok))
             (assert (search "earl:passed" (getf r-q :text)))
             (assert (getf r-ex :ok))
             (assert (search cid (getf r-ex :text))))
           ;; Inspect /status over ACP with socket-backed KB online!
           (let* ((in (make-string-input-stream
                       (format nil "~a~%~a~%"
                               (json:stringify (cl-ag:json-object "jsonrpc" "2.0" "id" 1 "method" "session/new"
                                                                  "params" (cl-ag:json-object "cwd" root)))
                               (json:stringify (cl-ag:json-object "jsonrpc" "2.0" "id" 2 "method" "_kb/status")))))
                  (out (make-string-output-stream)))
             (cl-ag:run-acp-server :input in :output out :synchronous-p t)
             (let ((text (get-output-stream-string out)))
               (assert (search "\"seq\":1" text))))
           ;; Verify Option A system-prompt auto-injection: project provider-disclosable fact appears,
           ;; while local-only org-wiki fact stays strictly out of GPA!
           (let ((ctx-local-org (kb:make-client-context :actor "user" :project "org-wiki" :domain "default"
                                                        :visibility :domain :provider-disclosable nil)))
             (kb:observe kb ctx-local-org :request "local-org-secret"
                         :attempt "org" :subject "urn:org:secret-note" :predicate "org:heading"
                         :object (list :literal "LOCAL-ONLY-WIKI-SECRET" :datatype "xsd:string")
                         :source "org/secret.org" :revision "r1" :environment "org"))
           (let ((sys (cl-ag::build-system-prompt root)))
             (assert (search "<kb_context" sys))
             (assert (search "earl:passed" sys))
             (assert (null (search "LOCAL-ONLY-WIKI-SECRET" sys))))
           ;; Check job_status returns valid list when empty
           (let ((r-js (cl-ag:execute-tool "job_status" (cl-ag:json-object) specs)))
             (assert (getf r-js :ok))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun run-e2e-tests ()
  (test-public-fixture-table)
  (test-ticket-g-end-to-end-demonstration)
  (test-ticket-j-discovery-and-held-out-comparison)
  (test-model-callable-agent-and-kb-tools)
  (format t "PASS: all Tickets D, G, J & Items 1.2/2.1 end-to-end checks (with VivaceGraph 5.1.0).~%")
  t)

(run-e2e-tests)
