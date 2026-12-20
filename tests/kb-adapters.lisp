;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)

(defpackage #:cl-ag-adapters-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:kb #:cl-ag-kb))
  (:documentation "Standalone tests for Ticket I (I1 code/graphify, I2 org, I3 selective context)."))

(in-package #:cl-ag-adapters-tests)

(defun test-i1-code-and-graphify ()
  (let* ((root (format nil "/tmp/cl-ag-i1-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (cl-ag::open-kb-service (format nil "~a/kb" root) :use-vg nil))
         (ctx (cl-ag::make-client-context :actor "scanner" :project "p1" :provider-disclosable t)))
    (unwind-protect
         (progn
           ;; Verify Git revision reading on current cl-ag checkout
           (let ((rev (cl-ag::read-git-revision ".")))
             (assert (and (stringp rev) (= (length rev) 40))))
           ;; Complete Graphify scan imports 2 edges
           (let* ((g1 "{\"repo\":\"repo1\",\"revision\":\"r1\",\"extractorVersion\":\"graphify/1.0\",\"edges\":[{\"from\":\"src/a.lisp\",\"to\":\"src/b.lisp\",\"relation\":\"imports\",\"confidence\":0.95},{\"from\":\"src/a.lisp\",\"to\":\"src/c.lisp\",\"relation\":\"calls\",\"confidence\":0.8}]}")
                  (r1 (cl-ag::import-graphify-json kb ctx g1 :source-id "gscan" :complete t))
                  ;; Repeat identical import is stable (0 new, 2 unchanged, 0 retracted)
                  (r1-repeat (cl-ag::import-graphify-json kb ctx g1 :source-id "gscan" :complete t)))
             (assert (= (getf r1 :imported) 2))
             (assert (= (getf r1 :retracted) 0))
             (assert (= (getf r1-repeat :imported) 0))
             (assert (= (getf r1-repeat :unchanged) 2))
             ;; Partial scan with only 1 edge MUST NOT retract the other edge!
             (let* ((g-partial "{\"repo\":\"repo1\",\"revision\":\"r1\",\"edges\":[{\"from\":\"src/a.lisp\",\"to\":\"src/b.lisp\",\"relation\":\"imports\"}]}")
                    (rp (cl-ag::import-graphify-json kb ctx g-partial :source-id "gscan" :complete nil)))
               (assert (= (getf rp :retracted) 0)))
             ;; Complete scan with only 1 edge retracts the missing edge cleanly!
             (let* ((g-complete2 "{\"repo\":\"repo1\",\"revision\":\"r1\",\"edges\":[{\"from\":\"src/a.lisp\",\"to\":\"src/b.lisp\",\"relation\":\"imports\"}]}")
                    (rc (cl-ag::import-graphify-json kb ctx g-complete2 :source-id "gscan" :complete t)))
               (assert (= (getf rc :retracted) 1)))
             ;; Consumer pin linking preserves exact revision identity
             (let ((pin (cl-ag::import-consumer-pin kb ctx
                                                    :consumer-repo "consumer-repo" :consumer-rev "c1"
                                                    :producer-repo "producer-repo" :producer-rev "r1"
                                                    :artifact-path "artifact.json")))
               (assert (search "producer-repo@r1:artifact.json" (getf pin :artifact-iri)))
               (assert (stringp (getf pin :used-claim))))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-i2-org-exclusions-moved-pages-and-preview ()
  (let* ((root (format nil "/tmp/cl-ag-i2-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (wiki (format nil "~a/wiki" root))
         (kb (cl-ag::open-kb-service (format nil "~a/kb" root) :use-vg nil))
         (ctx (cl-ag::make-client-context :actor "wiki-bot" :project "p1" :provider-disclosable t)))
    (unwind-protect
         (progn
           (ensure-directories-exist (format nil "~a/notes/arch.org" wiki))
           (ensure-directories-exist (format nil "~a/private/secret.org" wiki))
           (write-text (format nil "~a/notes/arch.org" wiki)
                       "* Consumer Build Design
:PROPERTIES:
:ID: design-001
:END:
- Source: repo1/rev1
- Correction: Consumer c1 actually pins r1, not r2.
See [[file:../notes/other.org][Other]] and [[file:../private/secret.org][Secret]]
#+begin_src lisp
(error \"MUST NEVER BE EVALUATED!\")
#+end_src

** TODO Check pinned dependency
This TODO is informational only, not execution authority.

** Secret section :private:
Must be excluded by tag!
")
           (write-text (format nil "~a/private/secret.org" wiki)
                       "* Top Secret
Should never be traversed or read!
")
           (let ((imp (cl-ag::import-org-directory kb ctx wiki :revision "v1")))
             ;; private/ directory was excluded BEFORE traversal!
             (assert (= (length (getf imp :files-visited)) 1))
             (assert (some (lambda (p) (search "private" p)) (getf imp :skipped-paths)))
             ;; Open action recorded as metadata, ZERO jobs/attempts created!
             (assert (= (getf imp :open-actions) 1))
             (assert (zerop (hash-table-count (kb:service-attempts kb))))
             ;; Excluded link target was NOT imported
             (maphash (lambda (id c)
                        (declare (ignore id))
                        (let ((o (getf c :object)))
                          (when (cl-ag:typed-literal-p o)
                            (assert (null (search "secret.org" (princ-to-string (getf o :value))))))))
                      (kb:service-claims kb)))
           ;; Simulate moved page: move notes/arch.org -> moved/arch.org keeping :ID: design-001
           (ensure-directories-exist (format nil "~a/moved/arch.org" wiki))
           (uiop:copy-file (format nil "~a/notes/arch.org" wiki) (format nil "~a/moved/arch.org" wiki))
           (delete-file (format nil "~a/notes/arch.org" wiki))
           (cl-ag:import-org-directory kb ctx wiki :revision "v2")
           ;; Stable node IRI design-001 preserved across move!
           (let ((found-stable nil))
             (maphash (lambda (id c)
                        (declare (ignore id))
                        (when (string= (getf c :subject) "urn:cl-ag:org:node:design-001")
                          (setf found-stable t)))
                      (kb:service-claims kb))
             (assert found-stable))
           ;; Reviewable publication preview does NOT write back and deduplicates against existing text!
           (let* ((p1 (cl-ag::preview-org-publication kb ctx :existing-org-text ""))
                  (p2 (cl-ag::preview-org-publication kb ctx :existing-org-text (getf p1 :preview))))
             (assert (null (getf p1 :written-p)))
             (assert (plusp (getf p1 :new-entries)))
             (assert (= (getf p2 :new-entries) 0))
             (assert (= (getf p2 :deduplicated) (getf p1 :new-entries)))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-i3-selective-context-blind-reviewer-and-disclosure ()
  (let* ((root (format nil "/tmp/cl-ag-i3-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (cl-ag::open-kb-service (format nil "~a/kb" root) :domain "corp" :use-vg nil))
         (eng (cl-ag::make-rule-engine kb))
         (ctx-pub (cl-ag::make-client-context :actor "inv1" :project "p1" :domain "corp" :provider-disclosable t))
         (ctx-local (cl-ag::make-client-context :actor "inv1" :project "p1" :domain "corp" :provider-disclosable nil))
         (ctx-prov (cl-ag::make-client-context :actor "model" :project "p1" :domain "corp" :for-provider t))
         (ctx-other-dom (cl-ag::make-client-context :actor "other" :project "p1" :domain "other-domain")))
    (unwind-protect
         (progn
           ;; Seed facts: observed measurement, local-only secret fact, disputed outcome, and inferred conclusion
           (kb:observe kb ctx-pub :request "q1" :attempt "a1" :subject "urn:art:r1"
                       :predicate "prov:wasGeneratedBy" :object "urn:prod:1"
                       :source "ver1" :revision "r1" :environment "env1" :at "2026-12-16T10:00:00Z")
           (kb:observe kb ctx-pub :request "q2" :attempt "a1" :subject "urn:cons:c1"
                       :predicate "prov:used" :object "urn:art:r1"
                       :source "ver1" :revision "r1" :environment "env1" :at "2026-12-16T10:00:00Z")
           ;; Local-only fact MUST be omitted for provider context!
           (kb:observe kb ctx-local :request "q-sec" :attempt "a1" :subject "urn:internal:secret"
                       :predicate "earl:outcome" :object "earl:failed"
                       :source "local" :revision "r1" :environment "env1" :at "2026-12-16T10:00:00Z")
           ;; Derive inferred conclusion via pure S-expression rule
           (cl-ag:propose-and-admit-rule
            eng
            '(:id "comm" :version 1
              :head ("prov:wasInformedBy" "?b" "?a")
              :body (("prov:used" "?b" "?x") ("prov:wasGeneratedBy" "?x" "?a")))
            :scope "p1" :rationale "provenance")
           ;; Create a dispute on urn:res:disp
           (kb:observe kb ctx-pub :request "qd1" :attempt "a1" :subject "urn:res:disp"
                       :predicate "earl:outcome" :object "earl:failed"
                       :source "v1" :revision "r1" :environment "env1" :at "2026-12-16T10:00:00Z")
           (kb:observe kb ctx-pub :request "qd2" :attempt "a2" :subject "urn:res:disp"
                       :predicate "earl:outcome" :object "earl:passed"
                       :source "v2" :revision "r1" :environment "env1" :at "2026-12-16T10:00:00Z")
           ;; 1. Provider context omits local-only secret, marks disputed items, respects 512 token cap
           (let ((pkt (cl-ag:build-context-packet kb ctx-prov :max-tokens 512)))
             (assert (<= (getf pkt :estimated-tokens) 512))
             (assert (null (search "urn:internal:secret" (getf pkt :text))))
             (assert (search "[DISPUTED]" (getf pkt :text)))
             (assert (search "prov:wasInformedBy" (getf pkt :text))))
           ;; 2. Blind reviewer BEFORE first submission sees measurements, WITHHOLDS inferred peer conclusions!
           (let ((blind (cl-ag:build-context-packet kb ctx-prov :blind-reviewer t :first-submission-done-p nil))
                 (after (cl-ag:build-context-packet kb ctx-prov :blind-reviewer t :first-submission-done-p t)))
             (assert (search "BLIND REVIEW" (getf blind :text)))
             (assert (null (search "prov:wasInformedBy" (getf blind :text))))
             (assert (search "prov:used" (getf blind :text)))
             ;; After first submission, peer conclusions become visible!
             (assert (search "prov:wasInformedBy" (getf after :text))))
           ;; 3. Disallowed domain receives empty context!
           (let ((other (cl-ag:build-context-packet kb ctx-other-dom)))
             (assert (null (getf other :included-ids))))
           ;; 4. Tight token budget truncates cleanly and returns :more-ids!
           (let ((tiny (cl-ag:build-context-packet kb ctx-prov :max-tokens 40)))
             (assert (<= (getf tiny :estimated-tokens) 40))
             (assert (plusp (length (getf tiny :more-ids)))))
           ;; 5. Change-cursor delta detects new facts added during disconnect
           (let* ((seq-before (kb:service-seq kb))
                  (no-change (cl-ag:context-delta-since kb ctx-prov seq-before)))
             (assert (not (getf no-change :changed-p)))
             (kb:observe kb ctx-pub :request "q-after" :attempt "a3" :subject "urn:res:new"
                         :predicate "earl:outcome" :object "earl:passed"
                         :source "v3" :revision "r2" :environment "env1" :at "2026-12-16T10:05:00Z")
             (let ((delta (cl-ag:context-delta-since kb ctx-prov seq-before)))
               (assert (getf delta :changed-p))
               (assert (search "urn:res:new" (getf delta :text))))))
      (cl-ag::close-kb-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-wiki-operations-and-dedup ()
  "Verify Item 1.4 content-hashed Org dedup and Item 3.1 kb-wiki-ingest/query/lint/capture."
  (let* ((root (format nil "/tmp/cl-ag-wiki-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (kb (kb:open-service (format nil "~a/kb" root) :domain "wiki" :use-vg t))
         (ctx (kb:make-client-context :actor "user" :project "org-wiki" :domain "wiki"
                                      :visibility :domain :provider-disclosable nil)))
    (unwind-protect
         (progn
           ;; Duplicate links on one Org page must deduplicate cleanly (0 duplicate triples!)
           (let* ((org-text "* Notes\nSee [[https://criu.org/Checkpoint/Restore]] and [[https://criu.org/Checkpoint/Restore]]\n")
                  (parsed (cl-ag:parse-org-text org-text :source-path "criu.org")))
             (cl-ag::import-org-parsed-into-kb kb ctx parsed :page-label "criu.org" :source-id "org/criu.org" :revision "r1"))
           ;; Ingest + supersede + capture + query + lint
           (let* ((i1 (cl-ag:kb-wiki-ingest kb ctx :title "GPU quota policy" :body "Max 8 GPUs per job" :source "jira/ABC-1"))
                  (i2 (cl-ag:kb-wiki-ingest kb ctx :title "GPU quota policy v2" :body "Raised to 16 GPUs"
                                            :source "jira/ABC-2" :supersedes (getf i1 :claim-id) :todo t))
                  (cap (cl-ag:kb-wiki-capture kb ctx :title "Follow up on S3 mount" :note "Check NVMe speed" :todo t))
                  (q (cl-ag:kb-wiki-query kb ctx :query "GPU quota"))
                  (q-todo (cl-ag:kb-wiki-query kb ctx :open-actions-only t))
                  (lint (cl-ag:kb-wiki-lint kb ctx)))
             (assert (stringp (getf i1 :claim-id)))
             (assert (stringp (getf i2 :supersedes-claim)))
             (assert (stringp (getf i2 :todo-claim)))
             (assert (null (getf i2 :written-to-org-p)))
             (assert (stringp (getf cap :claim-id)))
             (assert (>= (getf q :count) 2))
             (assert (>= (getf q-todo :count) 2))
             ;; Zero jobs created from TODOs; zero duplicate triples!
             (assert (zerop (hash-table-count (kb:service-attempts kb))))
             (assert (null (getf lint :duplicate-triples)))
             (assert (getf lint :ok-p)))
           ;; Secret-bearing ingest is rejected!
           (assert (handler-case
                       (progn (cl-ag:kb-wiki-ingest kb ctx :title "Creds" :body "password=supersecret" :source "mail") nil)
                     (cl-ag:contract-error () t))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-item-22-graphify-reconcile-and-autoinject ()
  "Verify Item 2.2: NetworkX graphify-out/graph.json incremental reconciliation, caching,
turn-0 <kb_context> injection (:for-provider t excluding local-only org-wiki), and mid-session <kb_delta>."
  (let* ((root (format nil "/tmp/cl-ag-i22-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (proj (format nil "~a/demo-proj" root))
         (gpath (format nil "~a/graphify-out/graph.json" proj))
         (kb (kb:open-service (format nil "~a/kb" root) :domain "default" :use-vg nil))
         (sock (kb:start-socket-server kb))
         (ctx-org (kb:make-client-context :actor "wiki" :project "org-wiki" :domain "default"
                                          :visibility :domain :provider-disclosable nil))
         (ctx-proj (kb:make-client-context :actor "ci" :project "demo-proj" :domain "default"
                                           :visibility :project :provider-disclosable t)))
    (unwind-protect
         (progn
           (ensure-directories-exist gpath)
           ;; Write real Graphify NetworkX format ("links" + "source"/"target"/"built_at_commit")
           (write-text gpath
                       "{\"directed\":false,\"built_at_commit\":\"abc1234\",\"links\":[{\"source\":\"src/main.lisp\",\"target\":\"src/kb.lisp\",\"relation\":\"imports\",\"confidence_score\":1.0},{\"source\":\"src/kb.lisp\",\"target\":\"src/roles.lisp\",\"relation\":\"calls\",\"confidence_score\":0.9}]}")
           ;; Also add a local-only org-wiki claim that MUST NOT be auto-injected into GPA prompts!
           (kb:observe kb ctx-org :request "org-secret-1" :attempt "org-import"
                       :subject "urn:cl-ag:org:node:private-note" :predicate "org:heading"
                       :object (list :literal "LOCAL_WIKI_ONLY_SECRET_NOTE" :datatype "xsd:string")
                       :source "org/private-note.org" :revision "r1" :environment "org")
           ;; 1. First reconcile imports both NetworkX edges over Unix socket
           (let ((r1 (cl-ag:reconcile-project-graphify sock proj :max-edges nil :async nil)))
             (assert (= (getf r1 :imported) 2))
             (assert (string= (getf r1 :revision) "abc1234")))
           ;; 2. Second reconcile on unchanged file is a fast cache hit (:skipped :unchanged)
           (let ((r2 (cl-ag:reconcile-project-graphify sock proj :max-edges nil :async nil)))
             (assert (eq (getf r2 :skipped) :unchanged)))
           ;; 3. Invoke with *controller-kb* bound: turn 0 gets <kb_context> (no org-wiki!),
           ;;    turn 1 with no KB changes gets NO <kb_delta>, turn 2 after new fact gets <kb_delta>!
           (let* ((cl-ag:*controller-kb* sock)
                  (cl-ag::*autoinject-kb-context-p* t)
                  (turn 0)
                  (seen-sys nil)
                  (turn1-had-delta nil)
                  (turn2-had-delta nil)
                  (mock (make-instance
                         'cl-ag:mock-llm
                         :model "mock-econ"
                         :handler (lambda (msgs &key system &allow-other-keys)
                                    (incf turn)
                                    (cond
                                      ((= turn 1)
                                       (setf seen-sys system)
                                       (cl-ag:make-llm-response
                                        :tool-calls (list (cl-ag::make-tool-call-item
                                                           :id "tc1" :name "ls"
                                                           :arguments-json "{}" :arguments (cl-ag:json-object)))))
                                      ((= turn 2)
                                       (setf turn1-had-delta
                                             (some (lambda (m) (search "<kb_delta" (or (getf m :content) ""))) msgs))
                                       (kb:observe kb ctx-proj :request "mid-session-fact" :attempt "peer"
                                                   :subject "urn:cl-ag:demo:build" :predicate "earl:outcome"
                                                   :object "earl:failed" :source "peer-ci"
                                                   :revision "abc1234" :environment "env1")
                                       (cl-ag:make-llm-response
                                        :tool-calls (list (cl-ag::make-tool-call-item
                                                           :id "tc2" :name "ls"
                                                           :arguments-json "{}" :arguments (cl-ag:json-object)))))
                                      (t
                                       (setf turn2-had-delta
                                             (some (lambda (m) (search "<kb_delta" (or (getf m :content) ""))) msgs))
                                       (cl-ag:make-llm-response :text "done")))))))
             (let ((ans (cl-ag:invoke "check project" :cwd proj :llm mock
                                      :tools (cl-ag:make-local-file-tool-specs '("ls")))))
               (assert (string= ans "done"))
               (assert (search "<kb_context" seen-sys))
               (assert (search "graphify:imports" seen-sys))
               (assert (null (search "LOCAL_WIKI_ONLY_SECRET_NOTE" seen-sys)))
               (assert (not turn1-had-delta))
               (assert turn2-had-delta))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun run-adapter-tests ()
  (test-i1-code-and-graphify)
  (test-i2-org-exclusions-moved-pages-and-preview)
  (test-i3-selective-context-blind-reviewer-and-disclosure)
  (test-wiki-operations-and-dedup)
  (test-item-22-graphify-reconcile-and-autoinject)
  (format t "PASS: all Ticket I (I1/I2/I3), Item 2.2 & Item 3.1 checks.~%")
  t)

(run-adapter-tests)
