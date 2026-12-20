;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket I1: Git revision & Graphify JSON source adapter
;;; ============================================================================

(defun read-git-revision (repo-dir)
  "Read the current HEAD commit SHA of REPO-DIR as pure data, returning NIL if not a Git repo."
  (multiple-value-bind (out err code)
      (uiop:run-program (list "git" "-C" (namestring repo-dir) "rev-parse" "HEAD")
                        :output :string :error-output :string :ignore-error-status t)
    (declare (ignore err))
    (when (zerop code)
      (string-trim '(#\Space #\Tab #\Newline #\Return) out))))

(defvar *graphify-reconcile-cache* (make-hash-table :test #'equal)
  "Map from canonical project dir to (MTIME . SHA256-HEX) of the last reconciled graphify-out/graph.json.")

(defvar *graphify-reconcile-lock* (bt:make-lock "cl-ag-graphify-reconcile")
  "Lock serializing graphify-out/graph.json cache checks and active background runs.")

(defvar *graphify-reconcile-in-flight* (make-hash-table :test #'equal)
  "Set of project directories currently running a background Graphify reconciliation.")

(defun import-graphify-json (kb ctx json-text &key repo-id revision (environment "code")
                                                   (source-id "graphify-scan")
                                                   (extractor-version "graphify/1.0")
                                                   (complete t)
                                                   (max-bytes *kb-max-json-bytes*)
                                                   (max-edges nil))
  "Import Graphify JSON edges as data into KB under source-specific graphify: relations.
Accepts both compact {\"edges\":[{\"from\",\"to\",\"relation\"}]} and Graphify NetworkX
{\"links\":[{\"source\",\"target\",\"relation\"}],\"built_at_commit\":...} formats.
Works over both an in-process KB:SERVICE and a Unix socket path string.
Retains source ID, confidence, extractor version, and payload digest.
When COMPLETE is true (and MAX-EDGES did not truncate), reconciles by retracting previously
imported active edges from SOURCE-ID that are absent in this scan.
Partial scans (COMPLETE NIL or truncated by MAX-EDGES) NEVER retract missing edges!"
  (let* ((data (parse-bounded-json json-text :max-bytes max-bytes :max-string-length (max *kb-max-string-length* 65536)))
         (digest (sha256-hex json-text))
         (edges (or (gethash "edges" data) (gethash "links" data)))
         (rev (or revision (gethash "revision" data) (gethash "built_at_commit" data) "unknown"))
         (repo (or repo-id (gethash "repo" data) (getf ctx :project)))
         (ext-ver (or (gethash "extractorVersion" data) extractor-version))
         (seen-keys (make-hash-table :test #'equal))
         (imported 0)
         (unchanged 0)
         (retracted 0)
         (truncated nil))
    (unless (and (vectorp edges) (not (stringp edges)))
      (contract-fail :invalid "Graphify JSON requires array field \"edges\" or \"links\"."))
    ;; Gather existing active claims from this exact source-id in this project
    (let ((existing-by-key (make-hash-table :test #'equal)))
      (if (typep kb 'kb:service)
          (bt:with-lock-held ((kb:service-lock kb))
            (maphash (lambda (cid c)
                       (declare (ignore cid))
                       (when (and (not (getf c :retracted-p))
                                  (equal (getf c :source) source-id)
                                  (equal (getf c :project) (getf ctx :project))
                                  (kb:item-visible-p c ctx))
                         (setf (gethash (list (getf c :subject) (getf c :predicate) (getf c :object))
                                        existing-by-key)
                               c)))
                     (kb:service-claims kb)))
          (let* ((lu (kb:client-request kb (list :v 1 :op :lookup
                                                 :request (format nil "graphify-lu-~a" (subseq digest 0 12))
                                                 :data (list :project (getf ctx :project) :limit 500))
                                        ctx))
                 (claims (getf (getf lu :data) :claims)))
            (dolist (c claims)
              (when (and (getf c :current) (equal (getf c :source) source-id))
                (setf (gethash (list (expand-term (getf c :subject))
                                     (expand-term (getf c :predicate))
                                     (if (stringp (getf c :object))
                                         (expand-term (getf c :object))
                                         (getf c :object)))
                               existing-by-key)
                      c)))))
      (loop for edge across edges
            for idx from 0
            do (when (and max-edges (>= idx max-edges))
                 (setf truncated t)
                 (return))
               (unless (hash-table-p edge)
                 (contract-fail :invalid "Graphify edge[~d] must be an object." idx))
               (let* ((raw-from (or (gethash "from" edge) (gethash "source" edge)))
                      (raw-to (or (gethash "to" edge) (gethash "target" edge)))
                      (raw-rel (or (gethash "relation" edge) "links"))
                      (confidence (or (gethash "confidence_score" edge) (gethash "confidence" edge) 1.0)))
                 (when (and (stringp raw-from) (plusp (length raw-from))
                            (stringp raw-to) (plusp (length raw-to)))
                   (let* ((from-iri (make-repo-entity-id repo raw-from rev))
                          (to-iri (if (or (full-iri-p raw-to) (position #\: raw-to))
                                      (expand-term raw-to)
                                      (make-repo-entity-id repo raw-to rev)))
                          ;; Keep Graphify relations under source-specific namespace graphify:
                          (pred-compact (if (position #\: raw-rel) raw-rel (format nil "graphify:~a" raw-rel)))
                          (pred-iri (expand-term pred-compact))
                          (triple-key (list from-iri pred-iri to-iri)))
                     (unless (gethash triple-key seen-keys)
                       (setf (gethash triple-key seen-keys) t)
                       (if (gethash triple-key existing-by-key)
                           (incf unchanged)
                           (let* ((req-id (format nil "graphify-~a-~a"
                                                  source-id
                                                  (subseq (sha256-hex (format nil "~a|~a|~a|~a" from-iri pred-iri to-iri rev)) 0 16)))
                                  (rep (kb:client-request
                                        kb
                                        (list :v 1 :op :observe :request req-id
                                              :data (list :attempt (format nil "import-~a" ext-ver)
                                                          :subject from-iri
                                                          :predicate pred-compact
                                                          :object to-iri
                                                          :source source-id
                                                          :revision rev
                                                          :environment environment
                                                          :at (iso-timestamp)))
                                        ctx))
                                  (cid (getf (getf rep :data) :claim)))
                             (when cid
                               (when (typep kb 'kb:service)
                                 (bt:with-lock-held ((kb:service-lock kb))
                                   (let ((c (gethash cid (kb:service-claims kb))))
                                     (when c
                                       (setf (getf c :confidence) confidence
                                             (getf c :extractor-version) ext-ver
                                             (getf c :import-digest) digest)))))
                               (incf imported)))))))))
      ;; Reconcile ONLY when COMPLETE is true and not truncated; partial scans NEVER retract missing edges!
      (when (and complete (not truncated))
        (maphash (lambda (tkey claim)
                   (unless (gethash tkey seen-keys)
                     (let ((req-id (format nil "retract-~a-~a-~a" source-id (getf claim :id) (subseq digest 0 10))))
                       (kb:client-request
                        kb
                        (list :v 1 :op :retract :request req-id
                              :data (list :claim (getf claim :id)
                                          :reason "absent-in-complete-scan"))
                        ctx)
                       (incf retracted))))
                 existing-by-key)))
    (list :imported imported :unchanged unchanged :retracted retracted
          :truncated truncated :digest digest :revision rev
          :source source-id :complete (and (not (null complete)) (not truncated)))))

(defun reconcile-project-graphify (kb cwd &key ctx (max-edges 250) (async nil))
  "Incrementally reconcile <CWD>/graphify-out/graph.json into KB when present and changed.
Caches (MTIME . SHA256) per project so unchanged graphs are a fast no-op.
When ASYNC is true, runs in a background thread so session startup is never blocked."
  (let* ((project-dir (ignore-errors (fs:realpath-resolve (or cwd (fs:cwd)))))
         (graph-path (and project-dir (format nil "~a/graphify-out/graph.json"
                                              (string-right-trim "/" project-dir)))))
    (unless (and kb graph-path (probe-file graph-path))
      (return-from reconcile-project-graphify (list :skipped :absent)))
    (let* ((mtime (ignore-errors (file-write-date graph-path)))
           (cached (bt:with-lock-held (*graphify-reconcile-lock*)
                     (gethash project-dir *graphify-reconcile-cache*))))
      (when (and cached (eql (car cached) mtime))
        (return-from reconcile-project-graphify (list :skipped :unchanged :digest (cdr cached))))
      (flet ((do-reconcile ()
               (unwind-protect
                    (handler-case
                        (let* ((raw (uiop:read-file-string graph-path :external-format :utf-8))
                               (digest (sha256-hex raw)))
                          (if (and cached (equal (cdr cached) digest))
                              (progn
                                (bt:with-lock-held (*graphify-reconcile-lock*)
                                  (setf (gethash project-dir *graphify-reconcile-cache*) (cons mtime digest)))
                                (list :skipped :unchanged :digest digest))
                              (let* ((proj-name (or (car (last (pathname-directory
                                                                (uiop:ensure-directory-pathname project-dir))))
                                                    "default"))
                                     (eff-ctx (or ctx
                                                  (kb:make-client-context
                                                   :actor "graphify-reconciler"
                                                   :project proj-name
                                                   :domain (kb:service-domain-of kb)
                                                   :visibility :project
                                                   :provider-disclosable t
                                                   :origin "graphify-out")))
                                     (rev (read-git-revision project-dir))
                                     (res (import-graphify-json
                                           kb eff-ctx raw
                                           :repo-id proj-name
                                           :revision rev
                                           :source-id (format nil "graphify/~a" proj-name)
                                           :complete (null max-edges)
                                           :max-bytes (* 16 1024 1024)
                                           :max-edges max-edges)))
                                (bt:with-lock-held (*graphify-reconcile-lock*)
                                  (setf (gethash project-dir *graphify-reconcile-cache*) (cons mtime digest)))
                                res)))
                      (error (c)
                        (list :skipped :error :message (princ-to-string c))))
                 (bt:with-lock-held (*graphify-reconcile-lock*)
                   (remhash project-dir *graphify-reconcile-in-flight*)))))
        (bt:with-lock-held (*graphify-reconcile-lock*)
          (when (gethash project-dir *graphify-reconcile-in-flight*)
            (return-from reconcile-project-graphify (list :skipped :in-flight)))
          (setf (gethash project-dir *graphify-reconcile-in-flight*) t))
        (if async
            (progn
              (bt:make-thread #'do-reconcile :name (format nil "cl-ag-graphify-~a" (subseq (sha256-hex project-dir) 0 8)))
              (list :status :started :path graph-path))
            (do-reconcile))))))

(defun import-consumer-pin (kb ctx &key consumer-repo consumer-rev producer-repo producer-rev
                                        artifact-path (source-id "pin-manifest") (environment "env1"))
  "Record the exact pinned provenance link between CONSUMER-REPO@CONSUMER-REV and
PRODUCER-REPO@PRODUCER-REV:ARTIFACT-PATH (never joining by basename!)."
  (let* ((consumer-iri (make-repo-entity-id consumer-repo "pin.json" consumer-rev))
         (artifact-iri (make-repo-entity-id producer-repo artifact-path producer-rev))
         (producer-iri (make-repo-entity-id producer-repo "producer" producer-rev))
         (r1 (kb:observe kb ctx
                         :request (format nil "pin-gen-~a-~a-~a" producer-repo producer-rev artifact-path)
                         :attempt "pin-import"
                         :subject artifact-iri
                         :predicate "prov:wasGeneratedBy"
                         :object producer-iri
                         :source source-id
                         :revision producer-rev
                         :environment environment))
         (r2 (kb:observe kb ctx
                         :request (format nil "pin-use-~a-~a-~a-~a" consumer-repo consumer-rev producer-repo producer-rev)
                         :attempt "pin-import"
                         :subject consumer-iri
                         :predicate "prov:used"
                         :object artifact-iri
                         :source source-id
                         :revision consumer-rev
                         :environment environment)))
    (list :generated-claim (getf (getf r1 :data) :claim)
          :used-claim (getf (getf r2 :data) :claim)
          :consumer-iri consumer-iri
          :artifact-iri artifact-iri
          :producer-iri producer-iri)))
