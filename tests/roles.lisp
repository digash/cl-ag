;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)
(unless (fboundp 'cl-ag::resolve-role)
  (load (truename (merge-pathnames "../src/roles.lisp" *load-truename*))))

(defpackage #:cl-ag-role-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:bt #:bordeaux-threads))
  (:documentation "Standalone tests for Ticket B: role resolution, shared/attempt budgets, and pure decisions."))

(in-package #:cl-ag-role-tests)

(defparameter *test-catalog*
  '((:id "premium-model" :name "Premium" :provider "openai" :reasoning t
     :context-window 200000 :max-tokens 16000
     :cost (:input 10.0d0 :output 30.0d0 :cache-read 2.5d0))
    (:id "econ-model" :name "Economical" :provider "anthropic" :reasoning t
     :context-window 200000 :max-tokens 8000
     :cost (:input 1.0d0 :output 5.0d0 :cache-read 0.25d0))
    (:id "no-reason-model" :name "Fast" :provider "openai" :reasoning nil
     :context-window 128000 :max-tokens 4096
     :cost (:input 0.5d0 :output 1.5d0 :cache-read 0.1d0))
    (:id "unpriced-model" :name "Unpriced" :provider "openai" :reasoning t
     :context-window 128000 :max-tokens 4096
     :cost nil)
    (:id "unbounded-out-model" :name "Unbounded" :provider "openai" :reasoning t
     :context-window 128000 :max-tokens nil
     :cost (:input 1.0d0 :output 2.0d0 :cache-read 0.5d0))))

(defun test-role-resolution-and-ordinary-session ()
  (let* ((cl-ag:*gateway-name* nil)
         (role-map `(("architect" :model "premium-model" :provider "openai" :effort "high"
                                  :caps (:calls 4 :seconds 60 :usd 5.0d0) :strict-cost-p t
                                  :backend-factory ,(lambda (spec &key prompt-cache-key)
                                                      (declare (ignore prompt-cache-key))
                                                      (make-instance 'cl-ag:mock-llm
                                                                     :model (getf spec :model)
                                                                     :handler (lambda (&rest args)
                                                                                (declare (ignore args))
                                                                                (cl-ag:make-llm-response
                                                                                 :text "arch-reply"
                                                                                 :input-tokens 100
                                                                                 :output-tokens 50)))))
                     ("investigator" :model "econ-model" :provider "anthropic" :effort "medium"
                                     :caps (:calls 8 :seconds 120 :usd 1.0d0)
                                     :backend-factory ,(lambda (spec &key prompt-cache-key)
                                                         (declare (ignore prompt-cache-key))
                                                         (make-instance 'cl-ag:mock-llm
                                                                        :model (getf spec :model)
                                                                        :handler (lambda (&rest args)
                                                                                   (declare (ignore args))
                                                                                   (cl-ag:make-llm-response
                                                                                    :text "econ-reply"
                                                                                    :input-tokens 200
                                                                                    :output-tokens 40)))))
                     ("bad-effort" :model "no-reason-model" :effort "high")
                     ("bad-provider" :model "econ-model" :provider "openai" :effort "medium")
                     ("no-price" :model "unpriced-model" :effort "medium" :caps (:usd 1.0d0))
                     ("strict-unbounded" :model "unbounded-out-model" :effort "medium" :strict-cost-p t)))
         ;; Two roles resolve to distinct providers/backends
         (arch (cl-ag::resolve-role "architect" role-map *test-catalog*))
         (inv (cl-ag::resolve-role "investigator" role-map *test-catalog*))
         (arch-llm (cl-ag::make-role-backend arch))
         (inv-llm (cl-ag::make-role-backend inv))
         ;; Third ordinary session keeps its model unchanged when role is NIL
         (ordinary-session (cl-ag:make-session :cwd "/tmp" :model "custom-ordinary-model")))
    (assert (string= (getf arch :provider) "openai"))
    (assert (string= (getf inv :provider) "anthropic"))
    (assert (string= (cl-ag::llm-model arch-llm) "premium-model"))
    (assert (string= (cl-ag::llm-model inv-llm) "econ-model"))
    (assert (null (cl-ag::resolve-role nil role-map *test-catalog*)))
    (assert (string= (cl-ag::session-model ordinary-session) "custom-ordinary-model"))
    ;; Reject missing route
    (assert (handler-case (progn (cl-ag::resolve-role "unknown-role" role-map *test-catalog*) nil)
              (cl-ag::role-resolution-error (e) (eq (cl-ag::role-error-reason e) :missing-route))))
    ;; Reject unsupported effort on non-reasoning model
    (assert (handler-case (progn (cl-ag::resolve-role "bad-effort" role-map *test-catalog*) nil)
              (cl-ag::role-resolution-error (e) (eq (cl-ag::role-error-reason e) :unsupported-effort))))
    ;; Reject silent provider switch
    (assert (handler-case (progn (cl-ag::resolve-role "bad-provider" role-map *test-catalog*) nil)
              (cl-ag::role-resolution-error (e) (eq (cl-ag::role-error-reason e) :provider-mismatch))))
    ;; Reject unknown price when USD cap requested
    (assert (handler-case (progn (cl-ag::resolve-role "no-price" role-map *test-catalog*) nil)
              (cl-ag::role-resolution-error (e) (eq (cl-ag::role-error-reason e) :unknown-price))))
    ;; Reject strict-cost without defensible hard output bound
    (assert (handler-case (progn (cl-ag::resolve-role "strict-unbounded" role-map *test-catalog*) nil)
              (cl-ag::role-resolution-error (e) (eq (cl-ag::role-error-reason e) :no-hard-cost-bound))))))

(defun test-fake-clock-deadline-cancel-and-decisions ()
  (let* ((now 1000.0d0)
         (cl-ag::*budget-clock-fn* (lambda () now))
         (cl-ag:*gateway-name* nil)
         (role-map '(("investigator" :model "econ-model" :effort "low"
                                     :caps (:calls 5 :seconds 30 :usd 1.0d0))))
         (role (cl-ag::resolve-role "investigator" role-map *test-catalog*))
         (run (cl-ag::make-shared-run-budget :id "run-clock" :max-calls 5 :max-usd 1.0d0 :seconds 20))
         (cancel (list nil))
         (att (cl-ag::make-attempt-budget-for-run run :id "a1" :role-spec role :cancel-flag cancel)))
    ;; Tighter parent deadline (20s) wins over child (30s)
    (assert (= (cl-ag::budget-remaining-seconds att) 20.0d0))
    (assert (eq (cl-ag::decide-budget-action att) :continue))
    ;; Clarification decision
    (setf (cl-ag::attempt-budget-clarification-reason att) "Ambiguous pin")
    (assert (eq (cl-ag::decide-budget-action att) :needs-clarification))
    (setf (cl-ag::attempt-budget-clarification-reason att) nil)
    ;; Advance fake clock past deadline -> :exhausted
    (setf now 1025.0d0)
    (multiple-value-bind (dec reason) (cl-ag::decide-budget-action att)
      (assert (eq dec :exhausted))
      (assert (eq reason :deadline-exceeded)))
    ;; Cancellation takes precedence
    (setf (car cancel) t)
    (assert (eq (cl-ag::decide-budget-action att) :cancelled))))

(defun test-concurrent-race-for-last-call ()
  "Two simultaneous attempts race for the final call on a shared run budget; exactly one succeeds."
  (let* ((cl-ag:*gateway-name* nil)
         (role-map '(("investigator" :model "econ-model" :effort "low"
                                     :caps (:calls 5 :seconds 60 :usd 1.0d0))))
         (role (cl-ag::resolve-role "investigator" role-map *test-catalog*))
         (run (cl-ag::make-shared-run-budget :id "run-race" :max-calls 1 :max-usd 1.0d0 :seconds 60))
         (a1 (cl-ag::make-attempt-budget-for-run run :id "race-1" :role-spec role))
         (a2 (cl-ag::make-attempt-budget-for-run run :id "race-2" :role-spec role))
         (start-flag nil)
         (lock (bt:make-lock "race-test"))
         (results nil))
    (flet ((racer (att)
             (loop until start-flag do (bt:thread-yield))
             (multiple-value-bind (res dec reason)
                 (cl-ag::reserve-budget att :calls 1 :input-tokens 100)
               (bt:with-lock-held (lock)
                 (push (list (cl-ag::attempt-budget-id att) (not (null res)) dec reason) results)))))
      (let ((t1 (bt:make-thread (lambda () (racer a1)) :name "racer-1"))
            (t2 (bt:make-thread (lambda () (racer a2)) :name "racer-2")))
        (sleep 0.02)
        (setf start-flag t)
        (bt:join-thread t1)
        (bt:join-thread t2)))
    (assert (= (length results) 2))
    (assert (= (count t results :key #'second) 1) nil
            "Expected exactly 1 winner, got ~s" results)
    (assert (= (count :exhausted results :key #'third) 1))))

(defun test-usage-reconciliation-retries-compaction-and-unknown ()
  (let* ((now 500.0d0)
         (cl-ag::*budget-clock-fn* (lambda () now))
         (cl-ag:*gateway-name* nil)
         (role-map '(("investigator" :model "econ-model" :effort "low"
                                     :caps (:calls 10 :seconds 60 :usd 1.0d0))))
         (role (cl-ag::resolve-role "investigator" role-map *test-catalog*))
         (run (cl-ag::make-shared-run-budget :id "run-rec" :max-calls 4 :max-usd 1.0d0 :seconds 60))
         (a1 (cl-ag::make-attempt-budget-for-run run :id "a1" :role-spec role)))
    ;; Normal LLM call with cached tokens:
    ;; 1000 input (600 cached @ 0.25/M, 400 uncached @ 1.0/M), 500 output @ 5.0/M
    ;; = (400*1 + 600*0.25 + 500*5) / 1e6 = (400 + 150 + 2500) / 1e6 = 0.00305 USD
    (let ((r1 (cl-ag::reserve-budget a1 :kind :llm :input-tokens 1000)))
      (assert r1)
      (cl-ag::reconcile-budget a1 r1 :outcome :ok
                               :input-tokens 1000 :output-tokens 500 :cached-tokens 600)
      (assert (< (abs (- (cl-ag::attempt-budget-usd-used a1) 0.00305d0)) 1.0d-9)))
    ;; Retry & compaction accounting
    (let ((r2 (cl-ag::reserve-budget a1 :kind :retry :input-tokens 1000)))
      (cl-ag::reconcile-budget a1 r2 :outcome :failed-with-usage :input-tokens 1000 :output-tokens 0))
    (let ((r3 (cl-ag::reserve-budget a1 :kind :compaction :input-tokens 2000)))
      (cl-ag::reconcile-budget a1 r3 :outcome :ok :input-tokens 2000 :output-tokens 200))
    (assert (= (cl-ag::attempt-budget-retries a1) 1))
    (assert (= (cl-ag::attempt-budget-compactions a1) 1))
    ;; Unknown outcome NEVER auto-refunds reserved call or cost!
    (let* ((before-usd (cl-ag::run-budget-usd-used run))
           (r4 (cl-ag::reserve-budget a1 :kind :llm :input-tokens 1000))
           (res-usd (cl-ag::reservation-reserved-usd r4)))
      (cl-ag::reconcile-budget a1 r4 :outcome :unknown)
      (assert (= (cl-ag::run-budget-calls-used run) 4))
      (assert (= (cl-ag::run-budget-unknown-outcomes run) 1))
      (assert (< (abs (- (cl-ag::run-budget-usd-used run) (+ before-usd res-usd))) 1.0d-9)))
    ;; A fresh child session/attempt on the same parent run CANNOT reset the parent cap (4/4 used!)
    (let ((a-fresh (cl-ag::make-attempt-budget-for-run run :id "a-fresh" :role-spec role :max-calls 10)))
      (multiple-value-bind (res dec reason) (cl-ag::reserve-budget a-fresh :calls 1)
        (assert (null res))
        (assert (eq dec :exhausted))
        (assert (eq reason :run-call-limit))))))

(defun run-role-tests ()
  (test-role-resolution-and-ordinary-session)
  (test-fake-clock-deadline-cancel-and-decisions)
  (test-concurrent-race-for-last-call)
  (test-usage-reconciliation-retries-compaction-and-unknown)
  (format t "PASS: all Ticket B role-resolution and budget checks.~%")
  t)

(run-role-tests)
