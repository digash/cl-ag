;;;; -*- mode: lisp -*-

(in-package #:cl-user)

(load (merge-pathnames "support.lisp" *load-truename*))

(unless (asdf:find-system :cl-ag nil)
  (asdf:load-asd (truename (merge-pathnames "../cl-ag.asd" *load-truename*))))
(asdf:load-system :cl-ag)

(defpackage #:cl-ag-kb-knowledge-tests
  (:use #:cl #:test-support)
  (:local-nicknames (#:kb #:cl-ag-kb))
  (:documentation "Tests for unified KB knowledge storage, prompt/approver integration, file migration, and socket backup/restore.
Run with: guix shell -D -f guix.scm -- sbcl --no-userinit --non-interactive --load tests/kb-knowledge.lisp"))

(in-package #:cl-ag-kb-knowledge-tests)

(defun make-temp-root (prefix)
  "Create a unique temporary directory path under /tmp for PREFIX."
  (format nil "/tmp/~a-~d-~d" prefix (sb-posix:getpid) (random 1000000 (make-random-state t))))

(defun test-knowledge-crud-safety-and-updates ()
  "Verify knowledge put/get/search, idempotency, update retraction, markdown Lisp snippets, and secret/reader-eval guards."
  (let* ((root (make-temp-root "cl-ag-know-crud"))
         (kb (kb:open-service (format nil "~a/kb" root) :domain "test"))
         (ctx (kb:make-client-context :actor "tester" :project "default" :domain "test"
                                      :allowed-projects '(:all) :visibility :domain
                                      :provider-disclosable t)))
    (unwind-protect
         (let* ((r1 (cl-ag:kb-knowledge-put
                     kb ctx
                     :scope "global" :slug "lisp-style" :kind "instruction" :priority "always"
                     :title "Lisp style" :description "Self-documenting Lisp, no comments"
                     :body (format nil "Write clear functions:~%```lisp~%(defun helper (x) (1+ x))~%```")
                     :order 10 :source "test/doc" :revision "r1"))
                (r1-dup (cl-ag:kb-knowledge-put
                         kb ctx
                         :scope "global" :slug "lisp-style" :kind "instruction" :priority "always"
                         :title "Lisp style" :description "Self-documenting Lisp, no comments"
                         :body (format nil "Write clear functions:~%```lisp~%(defun helper (x) (1+ x))~%```")
                         :order 10 :source "test/doc" :revision "r1")))
           (assert (= (getf r1 :committed) 7))
           (assert (= (getf r1-dup :committed) 0))
           (assert (= (getf r1-dup :unchanged) 7))
           (let ((r2 (cl-ag:kb-knowledge-put
                      kb ctx
                      :scope "global" :slug "lisp-style" :kind "instruction" :priority "always"
                      :title "Lisp style" :description "Updated description"
                      :body "Updated body with (lambda (x) x)."
                      :order 10 :source "test/doc" :revision "r2")))
             (assert (= (getf r2 :retracted) 2))
             (assert (= (getf r2 :committed) 2)))
           (let ((entries (cl-ag:kb-knowledge-entries kb ctx :scope "global")))
             (assert (= (length entries) 1))
             (assert (string= (getf (first entries) :description) "Updated description"))
             (assert (search "(lambda (x) x)" (getf (first entries) :body))))
           (assert (handler-case
                       (progn
                         (cl-ag:kb-knowledge-put kb ctx
                                                 :scope "global" :slug "bad-secret" :kind "reference"
                                                 :title "Bad" :body "token = ghp_1234567890abcdefghij123456")
                         nil)
                     (cl-ag:contract-error () t)))
           (assert (handler-case
                       (progn
                         (cl-ag:kb-knowledge-put kb ctx
                                                 :scope "global" :slug "bad-eval" :kind "reference"
                                                 :title "Bad" :body "Attempt #.(+ 1 2) eval")
                         nil)
                     (cl-ag:contract-error () t))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-prompt-approver-and-context-isolation ()
  "Verify Turn-0 prompt uses KB global/project always-entries, approver reads global ONLY, and <kb_context> renders Knowledge index cleanly."
  (let* ((root (make-temp-root "cl-ag-know-prompt"))
         (kb (kb:open-service (format nil "~a/kb" root) :domain "default"))
         (sock (kb:start-socket-server kb :socket-path (format nil "~a/kb.sock" root)))
         (ctx (kb:make-client-context :actor "tester" :project "default" :domain "default"
                                      :allowed-projects '(:all) :visibility :domain
                                      :provider-disclosable t)))
    (unwind-protect
         (progn
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "global" :slug "data-policy" :kind "policy" :priority "always"
                                   :title "Data policy" :body "Never exfiltrate firm data." :order 1)
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "global" :slug "math-rule" :kind "instruction" :priority "always"
                                   :title "Math rule" :body "Render inline math with LaTeX." :order 10)
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "demo-proj" :slug "proj-rule" :kind "instruction" :priority "always"
                                   :title "Project rule" :body "Project specific always rule." :order 10)
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "demo-proj" :slug "deploy-note" :kind "reference" :priority "index"
                                   :title "Deploy note" :description "Always use pinned Guix toolchain"
                                   :body "Long deployment details only fetched on demand." :order 400)
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "other-proj" :slug "secret-proj" :kind "instruction" :priority "always"
                                   :title "Other project" :body "MUST NOT appear in demo-proj." :order 10)
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "global" :slug "shared-skill" :kind "skill" :priority "index"
                                   :title "shared-skill" :description "Global skill description"
                                   :body "Global skill body." :order 20)
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "demo-proj" :slug "shared-skill" :kind "skill" :priority "index"
                                   :title "shared-skill" :description "Project skill override"
                                   :body "Project skill body." :order 20)
           (cl-ag:kb-knowledge-put kb ctx
                                   :scope "other-proj" :slug "other-skill" :kind "skill" :priority "index"
                                   :title "other-skill" :description "Must not leak"
                                   :body "Other project skill." :order 20)
           (let ((cl-ag:*controller-kb* sock)
                 (cl-ag::*autoinject-kb-context-p* t))
             (let ((prompt (cl-ag::build-system-prompt "/tmp/demo-proj")))
               (assert (search "Never exfiltrate firm data." prompt))
               (assert (search "Render inline math with LaTeX." prompt))
               (assert (search "Project specific always rule." prompt))
               (assert (search "source=\"kb\"" prompt))
               (assert (search "Knowledge index:" prompt))
               (assert (search "Always use pinned Guix toolchain" prompt))
               (assert (null (search "Long deployment details only fetched on demand." prompt)))
               (assert (null (search "MUST NOT appear in demo-proj." prompt)))
               (assert (search "shared-skill (urn:cl-ag:knowledge:demo-proj:shared-skill)" prompt))
               (assert (search "Project skill override" prompt))
               (assert (null (search "other-skill" prompt))))
             (let ((skills (cl-ag:load-available-skills "/tmp/demo-proj")))
               (let ((sk (find "shared-skill" skills :key (lambda (s) (getf s :name)) :test #'string=)))
                 (assert sk)
                 (assert (string= "urn:cl-ag:knowledge:demo-proj:shared-skill" (getf sk :path)))
                 (assert (string= "Project skill body." (getf sk :body))))
               (assert (null (find "other-skill" skills :key (lambda (s) (getf s :name)) :test #'string=))))
             (multiple-value-bind (expanded expanded-p)
                 (cl-ag::expand-skill-prompt "/skill:shared-skill do it" "/tmp/demo-proj")
               (assert expanded-p)
               (assert (search "urn:cl-ag:knowledge:demo-proj:shared-skill" expanded))
               (assert (search "Project skill body." expanded))
               (assert (search "do it" expanded)))
             (let ((approver-text (cl-ag::read-user-instructions)))
               (assert (search "Never exfiltrate firm data." approver-text))
               (assert (search "Render inline math with LaTeX." approver-text))
               (assert (null (search "Project specific always rule." approver-text))))
             (let ((exported (cl-ag:export-knowledge-markdown sock ctx "demo-proj")))
               (assert (search "## Project rule" exported))
               (assert (search "## Deploy note" exported))
               (assert (search "Long deployment details only fetched on demand." exported)))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun test-file-migration-and-socket-backup-restore ()
  "Verify Markdown/memory file import, legacy stub retraction, and live socket :backup + restore round-trip."
  (let* ((root (make-temp-root "cl-ag-know-mig"))
         (kb (kb:open-service (format nil "~a/kb" root) :domain "default"))
         (sock (kb:start-socket-server kb :socket-path (format nil "~a/kb.sock" root)))
         (ctx (kb:make-client-context :actor "tester" :project "default" :domain "default"
                                      :allowed-projects '(:all) :visibility :domain
                                      :provider-disclosable t))
         (doc-path (format nil "~a/AGENTS.md" root))
         (mem-path (format nil "~a/feedback_no_comments.md" root))
         (bdir (format nil "~a/backup" root))
         (rdir (format nil "~a/restored" root)))
    (unwind-protect
         (progn
           (ensure-directories-exist doc-path)
           (write-text doc-path (format nil "# Guide~%~%## Rule One~%~%Always test.~%~%## Rule Two~%~%Never guess.~%"))
           (write-text mem-path
                       (format nil "---~%name: no-comments~%description: \"Avoid inline comments\"~%metadata:~%  type: feedback~%---~%~%Use docstrings instead of comments.~%"))
           (let ((dres (cl-ag:import-markdown-doc-into-kb sock ctx doc-path :scope "sample" :split-sections t))
                 (mres (cl-ag:import-memory-file-into-kb sock ctx mem-path :scope "sample")))
             (assert (= (length dres) 2))
             (assert (string= (getf mres :kind) "feedback")))
           (let ((bad-rep (kb:socket-call sock (list :v 1 :op :backup :request "b-bad"
                                                     :data (list :backup-dir "/etc/evil")))))
             (assert (getf bad-rep :error)))
           (let ((rep (kb:socket-call sock (list :v 1 :op :backup :request "b-ok"
                                                 :data (list :backup-dir bdir)))))
             (assert (null (getf rep :error)))
             (assert (= (length (getf (getf rep :data) :sha256)) 64))
             (assert (plusp (getf (getf rep :data) :bytes)))
             (assert (probe-file (getf (getf rep :data) :snapshot))))
           (let ((restored (kb:restore bdir rdir :domain "default")))
             (unwind-protect
                  (let ((entries (cl-ag:kb-knowledge-entries restored ctx :scope "sample")))
                    (assert (= (length entries) 3))
                    (assert (find "no-comments" entries :key (lambda (e) (getf e :title)) :test #'string=)))
               (kb:close-service restored))))
      (kb:close-service kb)
      (ignore-errors (uiop:delete-directory-tree (uiop:ensure-directory-pathname root) :validate t)))))

(defun run-kb-knowledge-tests ()
  "Run all KB knowledge, prompt integration, migration, and socket backup/restore tests."
  (test-knowledge-crud-safety-and-updates)
  (test-prompt-approver-and-context-isolation)
  (test-file-migration-and-socket-backup-restore)
  (format t "PASS: cl-ag KB knowledge tests.~%")
  t)

(run-kb-knowledge-tests)
