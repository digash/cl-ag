;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)

(defpackage #:cl-ag-agents-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:json #:com.inuoe.jzon))
  (:documentation "Standalone tests for Ticket F: isolated read-only/writer jobs, handles, cancellation, and safe restart."))

(in-package #:cl-ag-agents-tests)

(defun test-read-only-investigators-and-tool-scope ()
  (let* ((root (format nil "/tmp/cl-ag-f1-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (state (format nil "~a/state" root))
         (work (format nil "~a/work" root))
         (mgr (cl-ag::open-job-manager state))
         (seen-schemas nil))
    (unwind-protect
         (progn
           (ensure-directories-exist (format nil "~a/hello.txt" work))
           (write-text (format nil "~a/hello.txt" work) "format=1")
           ;; Reject empty/NIL tool scope (must NEVER silently fall back to default-tools!)
           (assert (handler-case (progn (cl-ag::make-local-file-tool-specs nil) nil)
                     (cl-ag:cl-ag-error () t)))
           ;; Reject read-only job requesting write/lisp
           (assert (handler-case (progn (cl-ag::start-agent-job mgr :objective "bad" :cwd work
                                                                :mode :read-only :allowed-tools '("read" "write"))
                                        nil)
                     (cl-ag:cl-ag-error () t)))
           ;; Two concurrent read-only investigators: one reads hello.txt, one attempts forbidden "write" tool
           (let* ((turn-a 0)
                  (llm-a (make-instance
                          'cl-ag:mock-llm
                          :model "econ-a"
                          :handler (lambda (msgs &key tools &allow-other-keys)
                                     (declare (ignore msgs))
                                     (push (mapcar (lambda (s) (getf s :name)) tools) seen-schemas)
                                     (incf turn-a)
                                     (if (= turn-a 1)
                                         (cl-ag:make-llm-response
                                          :tool-calls (list (cl-ag::make-tool-call-item
                                                             :id "tc1" :name "read"
                                                             :arguments-json "{\"path\":\"hello.txt\"}"
                                                             :arguments (cl-ag:json-object "path" "hello.txt"))))
                                         (cl-ag:make-llm-response :text "observed format=1")))))
                  (turn-b 0)
                  (veto-observed nil)
                  (llm-b (make-instance
                          'cl-ag:mock-llm
                          :model "econ-b"
                          :handler (lambda (msgs &key tools &allow-other-keys)
                                     (push (mapcar (lambda (s) (getf s :name)) tools) seen-schemas)
                                     (incf turn-b)
                                     (if (= turn-b 1)
                                         ;; Fabricated write tool call must be blocked at execution!
                                         (cl-ag:make-llm-response
                                          :tool-calls (list (cl-ag::make-tool-call-item
                                                             :id "tc2" :name "write"
                                                             :arguments-json "{\"path\":\"evil.txt\",\"content\":\"x\"}"
                                                             :arguments (cl-ag:json-object "path" "evil.txt" "content" "x"))))
                                         (progn
                                           (when (some (lambda (m)
                                                         (and (eq (getf m :role) :tool-result)
                                                              (not (getf m :ok))))
                                                       msgs)
                                             (setf veto-observed t))
                                           (cl-ag:make-llm-response :text "write blocked"))))))
                  (h1 (cl-ag::start-agent-job mgr :objective "Inspect hello.txt" :cwd work
                                              :mode :read-only :inputs '("repo1/rev1")
                                              :checks '("fixture-build") :llm llm-a))
                  (h2 (cl-ag::start-agent-job mgr :objective "Try forbidden tool" :cwd work
                                              :parent-id (getf h1 :job-id)
                                              :mode :read-only :inputs '("repo1/rev1")
                                              :checks '("fixture-build") :llm llm-b))
                  (r1 (cl-ag::wait-for-job mgr (getf h1 :job-id)))
                  (r2 (cl-ag::wait-for-job mgr (getf h2 :job-id))))
             (assert (eq (getf r1 :status) :completed))
             (assert (string= (getf r1 :result) "observed format=1"))
             (assert (equal (getf r1 :inputs) '("repo1/rev1")))
             (assert (plusp (length (getf r1 :attempt-id))))
             (assert (eq (getf r2 :status) :completed))
             (assert veto-observed)
             (assert (not (probe-file (format nil "~a/evil.txt" work))))
             ;; Schema enforcement: every investigator saw ONLY read/ls/find/grep
             (dolist (sch seen-schemas)
               (assert (equal (sort (copy-list sch) #'string<) '("find" "grep" "ls" "read"))))))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-cancellation-without-sibling-impact-and-safe-restart ()
  (let* ((root (format nil "/tmp/cl-ag-f2-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (state (format nil "~a/state" root))
         (work (format nil "~a/work" root))
         (mgr (cl-ag::open-job-manager state)))
    (unwind-protect
         (progn
           (ensure-directories-exist (format nil "~a/.keep" work))
           (let* ((slow-llm (make-instance
                             'cl-ag:mock-llm
                             :handler (lambda (&rest args)
                                        (declare (ignore args))
                                        (loop repeat 200
                                              do (when (cl-ag::cancelled-p)
                                                   (error 'cl-ag:agent-aborted :format-control "cancelled"))
                                                 (sleep 0.01))
                                        (cl-ag:make-llm-response :text "too late"))))
                  (fast-llm (make-instance
                             'cl-ag:mock-llm
                             :handler (lambda (&rest args)
                                        (declare (ignore args))
                                        (sleep 0.05)
                                        (cl-ag:make-llm-response :text "sibling-ok"))))
                  (h-slow (cl-ag::start-agent-job mgr :objective "Slow job" :cwd work :llm slow-llm))
                  (h-fast (cl-ag::start-agent-job mgr :objective "Fast sibling" :cwd work :llm fast-llm)))
             (sleep 0.02)
             (assert (cl-ag::cancel-job mgr (getf h-slow :job-id)))
             (let ((r-slow (cl-ag::wait-for-job mgr (getf h-slow :job-id)))
                   (r-fast (cl-ag::wait-for-job mgr (getf h-fast :job-id))))
               (assert (eq (getf r-slow :status) :cancelled))
               (assert (eq (getf r-fast :status) :completed))
               (assert (string= (getf r-fast :result) "sibling-ok"))))
           ;; Simulate crash while a job record was :RUNNING -> safe restart marks :NEEDS-RECONCILIATION
           (let ((crashed (cl-ag::make-agent-job :id "job-crashed-1" :work-id "work-x"
                                                 :attempt-id "att-x" :status :running
                                                 :objective "Interrupted" :cwd work)))
             (cl-ag::persist-job-unlocked mgr crashed))
           (let* ((mgr2 (cl-ag::open-job-manager state))
                  (st (cl-ag::get-job-status mgr2 "job-crashed-1")))
             (assert (eq (getf st :status) :needs-reconciliation))
             ;; Blind redispatch for work-x must be refused until reconciled!
             (assert (handler-case
                         (progn (cl-ag::start-agent-job mgr2 :objective "Retry blind" :work-id "work-x" :cwd work
                                                        :llm (make-instance 'cl-ag:mock-llm :handler (lambda (&rest a) (declare (ignore a)) "x")))
                                nil)
                       (cl-ag:cl-ag-error () t)))
             ;; Explicit reconciliation clears block
             (let ((rec (cl-ag::reconcile-job mgr2 "job-crashed-1" :status :failed :note "verified no writes")))
               (assert (eq (getf rec :status) :failed)))))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-writer-worktree-isolation ()
  "Two writer jobs operate in separate Git worktrees and separate state directories without affecting each other or main."
  (let* ((root (format nil "/tmp/cl-ag-f3-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (repo (format nil "~a/repo" root))
         (state (format nil "~a/state" root))
         (mgr (cl-ag::open-job-manager state)))
    (unwind-protect
         (progn
           (ensure-directories-exist (format nil "~a/base.txt" repo))
           (write-text (format nil "~a/base.txt" repo) "base")
           (uiop:run-program (list "git" "-C" repo "init" "-b" "main") :output :string)
           (uiop:run-program (list "git" "-C" repo "config" "user.email" "test@example.com") :output :string)
           (uiop:run-program (list "git" "-C" repo "config" "user.name" "Test") :output :string)
           (uiop:run-program (list "git" "-C" repo "add" "base.txt") :output :string)
           (uiop:run-program (list "git" "-C" repo "commit" "-m" "init") :output :string)
           (flet ((make-writer-llm (filename content)
                    (let ((n 0))
                      (make-instance
                       'cl-ag:mock-llm
                       :handler (lambda (&rest args)
                                  (declare (ignore args))
                                  (incf n)
                                  (if (= n 1)
                                      (cl-ag:make-llm-response
                                       :tool-calls (list (cl-ag::make-tool-call-item
                                                          :id "w1" :name "write"
                                                          :arguments-json "{}"
                                                          :arguments (cl-ag:json-object "path" filename "content" content))))
                                      (cl-ag:make-llm-response :text (format nil "wrote ~a" filename))))))))
             (let* ((h1 (cl-ag::start-agent-job mgr :objective "Write w1" :cwd repo :mode :writer
                                                :llm (make-writer-llm "w1.txt" "from-1")))
                    (h2 (cl-ag::start-agent-job mgr :objective "Write w2" :cwd repo :mode :writer
                                                :llm (make-writer-llm "w2.txt" "from-2")))
                    (r1 (cl-ag::wait-for-job mgr (getf h1 :job-id)))
                    (r2 (cl-ag::wait-for-job mgr (getf h2 :job-id))))
               (assert (eq (getf r1 :status) :completed))
               (assert (eq (getf r2 :status) :completed))
               ;; Distinct worktree cwds, neither polluted main repo or sibling!
               (assert (not (string= (getf r1 :cwd) (getf r2 :cwd))))
               (assert (probe-file (format nil "~a/w1.txt" (getf r1 :cwd))))
               (assert (not (probe-file (format nil "~a/w2.txt" (getf r1 :cwd)))))
               (assert (probe-file (format nil "~a/w2.txt" (getf r2 :cwd))))
               (assert (not (probe-file (format nil "~a/w1.txt" (getf r2 :cwd)))))
               (assert (not (probe-file (format nil "~a/w1.txt" repo))))
               (assert (not (probe-file (format nil "~a/w2.txt" repo))))
               (cl-ag::remove-isolated-worktree repo (getf r1 :cwd))
               (cl-ag::remove-isolated-worktree repo (getf r2 :cwd)))))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-isolated-per-job-run-budgets-and-expired-default-refresh ()
  "Regression test for pf self-test bug: jobs without explicit :run-id must not share or
permanently expire run-default budgets; explicit expired run-default budgets refresh cleanly."
  (let* ((root (format nil "/tmp/cl-ag-agents-budget-~d-~d" (sb-posix:getpid) (random 1000000 (make-random-state t))))
         (work (format nil "~a/work" root))
         (state (format nil "~a/state" root)))
    (unwind-protect
         (progn
           (ensure-directories-exist (format nil "~a/.keep" work))
           (ensure-directories-exist (format nil "~a/.keep" state))
           (let* ((mgr (cl-ag::open-job-manager state))
                  (ok-llm (make-instance 'cl-ag:mock-llm :model "mock-ok"
                                         :handler (lambda (msgs &key &allow-other-keys)
                                                    (declare (ignore msgs))
                                                    (cl-ag:make-llm-response :text "ok"))))
                  (h1 (cl-ag::start-agent-job mgr :objective "First tight job" :cwd work
                                              :llm ok-llm :max-calls 1 :seconds 1))
                  (r1 (cl-ag::wait-for-job mgr (getf h1 :job-id))))
             (assert (eq (getf r1 :status) :completed))
             (sleep 1.1)
             (let* ((h2 (cl-ag::start-agent-job mgr :objective "Second independent job" :cwd work
                                                :llm ok-llm :max-calls 4 :seconds 30))
                    (r2 (cl-ag::wait-for-job mgr (getf h2 :job-id))))
               (assert (eq (getf r2 :status) :completed))
               (assert (not (string= (getf r1 :run-id) (getf r2 :run-id)))))
             (setf (gethash "run-default" (cl-ag::jm-run-budgets mgr))
                   (cl-ag::make-shared-run-budget :id "run-default" :max-calls 1 :seconds -5))
             (let* ((h3 (cl-ag::start-agent-job mgr :objective "Refreshed default run" :cwd work
                                                :run-id "run-default" :llm ok-llm :max-calls 4 :seconds 30))
                    (r3 (cl-ag::wait-for-job mgr (getf h3 :job-id))))
               (assert (eq (getf r3 :status) :completed)))))
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun run-agents-tests ()
  (test-read-only-investigators-and-tool-scope)
  (test-cancellation-without-sibling-impact-and-safe-restart)
  (test-writer-worktree-isolation)
  (test-isolated-per-job-run-budgets-and-expired-default-refresh)
  (format t "PASS: all Ticket F isolated agent-job checks.~%")
  t)

(run-agents-tests)
