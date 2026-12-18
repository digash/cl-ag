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

(defun import-graphify-json (kb ctx json-text &key repo-id revision (environment "code")
                                                   (source-id "graphify-scan")
                                                   (extractor-version "graphify/1.0")
                                                   (complete t))
  "Import Graphify JSON edges as data into KB under source-specific graphify: relations.
Retains source ID, confidence, extractor version, and payload digest.
When COMPLETE is true, reconciles the complete import for SOURCE-ID by retracting previously
imported active edges from SOURCE-ID that are absent in this scan.
When COMPLETE is NIL (partial scan), NEVER retracts missing edges!
Returns plist (:imported :retracted :unchanged :digest :revision)."
  (let* ((data (parse-bounded-json json-text))
         (digest (canonical-payload-digest data))
         (edges (gethash "edges" data))
         (rev (or revision (gethash "revision" data) "unknown"))
         (repo (or repo-id (gethash "repo" data) (getf ctx :project)))
         (ext-ver (or (gethash "extractorVersion" data) extractor-version))
         (seen-keys (make-hash-table :test #'equal))
         (imported 0)
         (unchanged 0)
         (retracted 0))
    (unless (and (vectorp edges) (not (stringp edges)))
      (contract-fail :invalid "Graphify JSON requires array field \"edges\"."))
    ;; First gather existing active claims from this exact source-id in this project
    (let ((existing-by-key (make-hash-table :test #'equal)))
      (bt:with-lock-held ((kb-lock kb))
        (maphash (lambda (cid c)
                   (declare (ignore cid))
                   (when (and (not (getf c :retracted-p))
                              (equal (getf c :source) source-id)
                              (equal (getf c :project) (getf ctx :project))
                              (item-visible-p c ctx))
                     (setf (gethash (list (getf c :subject) (getf c :predicate) (getf c :object))
                                    existing-by-key)
                           c)))
                 (kb-claims kb)))
      (loop for edge across edges
            for idx from 0
            do (unless (hash-table-p edge)
                 (contract-fail :invalid "Graphify edge[~d] must be an object." idx))
               (let* ((raw-from (gethash "from" edge))
                      (raw-to (gethash "to" edge))
                      (raw-rel (or (gethash "relation" edge) "links"))
                      (confidence (or (gethash "confidence" edge) 1.0))
                      (from-iri (make-repo-entity-id repo raw-from rev))
                      (to-iri (if (or (full-iri-p raw-to) (position #\: raw-to))
                                  (expand-term raw-to)
                                  (make-repo-entity-id repo raw-to rev)))
                      ;; Keep Graphify relations under source-specific namespace graphify:
                      (pred-compact (if (position #\: raw-rel) raw-rel (format nil "graphify:~a" raw-rel)))
                      (pred-iri (expand-term pred-compact))
                      (triple-key (list from-iri pred-iri to-iri)))
                 (setf (gethash triple-key seen-keys) t)
                 (if (gethash triple-key existing-by-key)
                     (incf unchanged)
                     (let* ((req-id (format nil "graphify-~a-~a"
                                            source-id
                                            (subseq (sha256-hex (format nil "~a|~a|~a|~a" from-iri pred-iri to-iri rev)) 0 16)))
                            (obs (json-object
                                  "v" 1 "op" "observe" "request" req-id
                                  "data" (json-object
                                          "attempt" (format nil "import-~a" ext-ver)
                                          "subject" from-iri
                                          "predicate" pred-compact
                                          "object" to-iri
                                          "source" source-id
                                          "revision" rev
                                          "environment" environment
                                          "at" (iso-timestamp))))
                            (rep (kb-handle-request kb obs ctx))
                            (cid (json-get rep "data" "claim")))
                       (when cid
                         (bt:with-lock-held ((kb-lock kb))
                           (let ((c (gethash cid (kb-claims kb))))
                             (when c
                               (setf (getf c :confidence) confidence
                                     (getf c :extractor-version) ext-ver
                                     (getf c :import-digest) digest))))
                         (incf imported))))))
      ;; Reconcile ONLY when COMPLETE is true; partial scans NEVER retract missing edges!
      (when complete
        (maphash (lambda (tkey claim)
                   (unless (gethash tkey seen-keys)
                     (let ((req-id (format nil "retract-~a-~a-~a" source-id (getf claim :id) (subseq digest 0 10))))
                       (kb-handle-request kb
                                          (json-object "v" 1 "op" "retract" "request" req-id
                                                       "data" (json-object "claim" (getf claim :id)
                                                                           "reason" "absent-in-complete-scan"))
                                          ctx)
                       (incf retracted))))
                 existing-by-key)))
    (list :imported imported :unchanged unchanged :retracted retracted
          :digest digest :revision rev :source source-id :complete (not (null complete)))))

(defun import-consumer-pin (kb ctx &key consumer-repo consumer-rev producer-repo producer-rev
                                        artifact-path (source-id "pin-manifest") (environment "env1"))
  "Record the exact pinned provenance link between CONSUMER-REPO@CONSUMER-REV and
PRODUCER-REPO@PRODUCER-REV:ARTIFACT-PATH (never joining by basename!)."
  (let* ((consumer-iri (make-repo-entity-id consumer-repo "pin.json" consumer-rev))
         (artifact-iri (make-repo-entity-id producer-repo artifact-path producer-rev))
         (producer-iri (make-repo-entity-id producer-repo "producer" producer-rev))
         (r1 (kb-handle-request
              kb
              (json-object "v" 1 "op" "observe"
                           "request" (format nil "pin-gen-~a-~a-~a" producer-repo producer-rev artifact-path)
                           "data" (json-object "attempt" "pin-import"
                                               "subject" artifact-iri
                                               "predicate" "prov:wasGeneratedBy"
                                               "object" producer-iri
                                               "source" source-id
                                               "revision" producer-rev
                                               "environment" environment
                                               "at" (iso-timestamp)))
              ctx))
         (r2 (kb-handle-request
              kb
              (json-object "v" 1 "op" "observe"
                           "request" (format nil "pin-use-~a-~a-~a-~a" consumer-repo consumer-rev producer-repo producer-rev)
                           "data" (json-object "attempt" "pin-import"
                                               "subject" consumer-iri
                                               "predicate" "prov:used"
                                               "object" artifact-iri
                                               "source" source-id
                                               "revision" consumer-rev
                                               "environment" environment
                                               "at" (iso-timestamp)))
              ctx)))
    (list :generated-claim (json-get r1 "data" "claim")
          :used-claim (json-get r2 "data" "claim")
          :consumer-iri consumer-iri
          :artifact-iri artifact-iri
          :producer-iri producer-iri)))
