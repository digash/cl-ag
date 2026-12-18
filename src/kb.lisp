;;;; -*- mode: lisp -*-

(in-package #:cl-ag)

;;; ============================================================================
;;; Ticket E: Shared Knowledge Base service, durable evidence, cursors & claims
;;; ============================================================================

;;; Optional VivaceGraph 5.1.0 schema hooks — registered when :GRAPH-DB.SPACETIME
;;; is loaded in the image, while keeping build images completely free of live
;;; store handles until OPEN-KB-SERVICE runs at executable startup.

(defvar *kb-vg-schema-ready* nil
  "True once VivaceGraph claim/rule schema has been registered for :CL-AG-KB.")

(defun ensure-kb-vg-schema ()
  "Register VivaceGraph claim and rule schemas for :CL-AG-KB when VivaceGraph is loaded.
Creates no live store handles."
  (when (and (not *kb-vg-schema-ready*)
             (find-package :graph-db)
             (find-package :graph-db.spacetime))
    (let ((meta (symbol-value (find-symbol "*SCHEMA-NODE-METADATA*" :graph-db))))
      (when (hash-table-p meta)
        (unless (gethash :cl-ag-kb meta)
          (eval `(,(find-symbol "DEF-CLAIM-CLASSES" :graph-db.spacetime)
                  ,(intern "KB-CLAIM" :cl-ag) :cl-ag-kb))
          (when (find-package :graph-db.rules)
            (eval `(,(find-symbol "DEF-RULES-SCHEMA" :graph-db.rules) :cl-ag-kb))))))
    (setf *kb-vg-schema-ready* t))
  *kb-vg-schema-ready*)

(defun vg-open-store (store-dir)
  "Open or create a VivaceGraph on-disk store under STORE-DIR/vg/ when VivaceGraph is loaded.
Initializes VivaceGraph's system directory and type registry at runtime."
  (when (and (find-package :graph-db)
             (find-package :graph-db.spacetime))
    (ensure-kb-vg-schema)
    (let* ((sys-dir (format nil "~a/vg-sys/" (string-right-trim "/" store-dir)))
           (db-dir (format nil "~a/vg-db/" (string-right-trim "/" store-dir)))
           (sys-sym (find-symbol "*SYSTEM-DIRECTORY*" :graph-db))
           (reg-sym (find-symbol "*TYPE-REGISTRY*" :graph-db))
           (make-fn (find-symbol "MAKE-GRAPH" :graph-db))
           (open-fn (find-symbol "OPEN-GRAPH" :graph-db))
           (schema-file (format nil "~aschema.dat" db-dir)))
      (ensure-directories-exist (format nil "~a.keep" sys-dir))
      (ensure-directories-exist (format nil "~a.keep" db-dir))
      (setf (symbol-value sys-sym) sys-dir
            (symbol-value reg-sym) nil)
      (if (probe-file schema-file)
          (funcall open-fn :cl-ag-kb db-dir :buffer-pool-size 500)
          (funcall make-fn :cl-ag-kb db-dir :buffer-pool-size 500)))))

(defun vg-close-store (graph)
  "Cleanly close VivaceGraph handle GRAPH if non-NIL."
  (when (and graph (find-package :graph-db))
    (let ((close-fn (find-symbol "CLOSE-GRAPH" :graph-db)))
      (ignore-errors (funcall close-fn graph)))))

(defun iri->vg-relation (iri)
  "Reversibly encode exact-case IRI string into a VivaceGraph 5.1.0 canonical-relation-p key ([a-z0-9-]+)."
  (let ((octets (sb-ext:string-to-octets iri :external-format :utf-8)))
    (concatenate 'string "iri-" (string-downcase (crypto:byte-array-to-hex-string octets)))))

(defun vg-relation->iri (key)
  "Decode an IRI-<HEX> VivaceGraph relation key back to its exact-case IRI string."
  (if (uiop:string-prefix-p "iri-" key)
      (sb-ext:octets-to-string (crypto:hex-string-to-byte-array (subseq key 4))
                               :external-format :utf-8)
      key))

(defun vg-sanitize-producer (raw)
  "Encode RAW producer string into a VivaceGraph 5.1.0 canonical-producer-p key ([a-z0-9-/]+)."
  (let ((clean (re:regex-replace-all "[^a-z0-9/-]+" (string-downcase (or raw "kb")) "-")))
    (let ((trimmed (string-trim "-" clean)))
      (if (plusp (length trimmed)) trimmed "kb"))))

(defun vg-mirror-claim (graph claim)
  "Mirror accepted CLAIM plist into VivaceGraph store GRAPH when active."
  (when (and graph (find-package :graph-db) (find-package :graph-db.spacetime))
    (let* ((tx-mgr (funcall (find-symbol "TRANSACTION-MANAGER" :graph-db) graph))
           (ctor (find-symbol "MAKE-KB-CLAIM-BINARY" :cl-ag))
           (pred (iri->vg-relation (getf claim :predicate)))
           (subj (getf claim :subject))
           (obj (let ((o (getf claim :object)))
                  (if (stringp o) o (princ-to-string o))))
           (producer (vg-sanitize-producer (or (getf claim :actor) (getf claim :source) "kb"))))
      (when (and ctor (fboundp ctor))
        (handler-case
            (eval `(,(find-symbol "WITH-TRANSACTION" :graph-db) (,tx-mgr)
                     (,ctor :graph ,graph
                            :subject-namespace :entity
                            :subject-key ,subj
                            :relation ,pred
                            :object-namespace :value
                            :object-key ,obj
                            :producer ,producer
                            :standing :observed)))
          (error () nil))))))

;;; ----------------------------------------------------------------------------
;;; Service state & durable storage
;;; ----------------------------------------------------------------------------

(defstruct (kb-service (:conc-name kb-))
  "Single local owner of one durable knowledge graph per authorized data domain."
  (domain "default" :type string)
  (store-dir "" :type string)
  (lock (bt:make-lock "cl-ag-kb-service"))
  (vg-graph nil)
  (seq 0 :type integer)
  (min-seq 0 :type integer) ; changes strictly <= min-seq have been compacted/expired
  (max-history 10000 :type integer)
  (events nil :type list) ; newest-first list of event plists (:seq :op :at :visibility :project :provider-disclosable :payload)
  (claims (make-hash-table :test #'equal)) ; claim-id -> claim plist
  (claim-order nil :type list) ; newest-first list of claim-ids
  (dedup (make-hash-table :test #'equal)) ; "actor|req-id" -> (:digest D :reply JSON-STRING)
  (proposals (make-hash-table :test #'equal)) ; proposal-id -> proposal plist
  (disputes (make-hash-table :test #'equal)) ; dispute-id -> dispute witness plist
  (attempts (make-hash-table :test #'equal)) ; attempt-id -> attempt plist
  (work-owners (make-hash-table :test #'equal)) ; work-id -> active exclusive attempt-id
  (pending-digests (make-hash-table :test #'equal)) ; "input-digest|check" -> active attempt-id
  (run-budgets (make-hash-table :test #'equal)) ; run-id -> durable budget plist
  (plans (make-hash-table :test #'equal)) ; "plan-id@version" -> plan plist
  (socket-path nil)
  (listener nil)
  (server-thread nil)
  (running-p nil :type boolean)
  (closed-p nil :type boolean))

(defun kb-events-log-path (store-dir)
  (format nil "~a/events.ndjson" (string-right-trim "/" store-dir)))

(defun kb-snapshot-path (store-dir)
  (format nil "~a/state.sexp" (string-right-trim "/" store-dir)))

(defun kb-socket-default-path (store-dir)
  (format nil "~a/kb.sock" (string-right-trim "/" store-dir)))

(defun kb-persist-state-unlocked (kb)
  "Atomically persist KB snapshot state to disk under KB-LOCK."
  (let* ((fs::*bypass-guards* t)
         (dir (kb-store-dir kb))
         (path (kb-snapshot-path dir))
         (tmp (format nil "~a.tmp.~d" path (posix:getpid)))
         (claims-list nil)
         (dedup-list nil)
         (proposals-list nil)
         (disputes-list nil)
         (attempts-list nil)
         (work-list nil)
         (pending-list nil)
         (budgets-list nil)
         (plans-list nil))
    (maphash (lambda (k v) (push (cons k v) claims-list)) (kb-claims kb))
    (maphash (lambda (k v) (push (cons k v) dedup-list)) (kb-dedup kb))
    (maphash (lambda (k v) (push (cons k v) proposals-list)) (kb-proposals kb))
    (maphash (lambda (k v) (push (cons k v) disputes-list)) (kb-disputes kb))
    (maphash (lambda (k v) (push (cons k v) attempts-list)) (kb-attempts kb))
    (maphash (lambda (k v) (push (cons k v) work-list)) (kb-work-owners kb))
    (maphash (lambda (k v) (push (cons k v) pending-list)) (kb-pending-digests kb))
    (maphash (lambda (k v) (push (cons k v) budgets-list)) (kb-run-budgets kb))
    (maphash (lambda (k v) (push (cons k v) plans-list)) (kb-plans kb))
    (ensure-directories-exist tmp)
    (with-open-file (out tmp :direction :output :if-exists :supersede :external-format :utf-8)
      (with-standard-io-syntax
        (let ((*print-pretty* nil) (*print-readably* nil))
          (prin1 (list :v 1
                       :domain (kb-domain kb)
                       :seq (kb-seq kb)
                       :min-seq (kb-min-seq kb)
                       :max-history (kb-max-history kb)
                       :events (kb-events kb)
                       :claim-order (kb-claim-order kb)
                       :claims claims-list
                       :dedup dedup-list
                       :proposals proposals-list
                       :disputes disputes-list
                       :attempts attempts-list
                       :work-owners work-list
                       :pending-digests pending-list
                       :run-budgets budgets-list
                       :plans plans-list)
                 out)
          (terpri out))))
    (posix:rename tmp path)
    path))

(defun kb-load-state-unlocked (kb)
  "Restore persisted KB state from STATE.SEXP if present."
  (let ((path (kb-snapshot-path (kb-store-dir kb))))
    (when (probe-file path)
      (let ((data (with-open-file (in path :direction :input :external-format :utf-8)
                    (let ((*read-eval* nil))
                      (read in)))))
        (setf (kb-domain kb) (or (getf data :domain) (kb-domain kb))
              (kb-seq kb) (or (getf data :seq) 0)
              (kb-min-seq kb) (or (getf data :min-seq) 0)
              (kb-max-history kb) (or (getf data :max-history) 10000)
              (kb-events kb) (getf data :events)
              (kb-claim-order kb) (getf data :claim-order))
        (dolist (pair (getf data :claims)) (setf (gethash (car pair) (kb-claims kb)) (cdr pair)))
        (dolist (pair (getf data :dedup)) (setf (gethash (car pair) (kb-dedup kb)) (cdr pair)))
        (dolist (pair (getf data :proposals)) (setf (gethash (car pair) (kb-proposals kb)) (cdr pair)))
        (dolist (pair (getf data :disputes)) (setf (gethash (car pair) (kb-disputes kb)) (cdr pair)))
        (dolist (pair (getf data :attempts)) (setf (gethash (car pair) (kb-attempts kb)) (cdr pair)))
        (dolist (pair (getf data :work-owners)) (setf (gethash (car pair) (kb-work-owners kb)) (cdr pair)))
        (dolist (pair (getf data :pending-digests)) (setf (gethash (car pair) (kb-pending-digests kb)) (cdr pair)))
        (dolist (pair (getf data :run-budgets)) (setf (gethash (car pair) (kb-run-budgets kb)) (cdr pair)))
        (dolist (pair (getf data :plans)) (setf (gethash (car pair) (kb-plans kb)) (cdr pair)))))))

(defun open-kb-service (store-dir &key (domain "default") (max-history 10000) (use-vg t))
  "Open or create a durable KB-SERVICE owning STORE-DIR for authorized data DOMAIN.
Initializes VivaceGraph storage only at runtime when USE-VG is true and VivaceGraph is loaded."
  (let* ((dir (string-right-trim "/" (namestring store-dir)))
         (kb (make-kb-service :domain domain :store-dir dir :max-history max-history)))
    (ensure-directories-exist (format nil "~a/.keep" dir))
    (bt:with-lock-held ((kb-lock kb))
      (kb-load-state-unlocked kb)
      (when use-vg
        (setf (kb-vg-graph kb) (ignore-errors (vg-open-store dir)))))
    kb))

(defun close-kb-service (kb)
  "Cleanly shut down KB's socket listener (if running), persist state, and close its VivaceGraph handle."
  (when kb
    (setf (kb-running-p kb) nil)
    (when (kb-listener kb)
      (ignore-errors (sb-bsd-sockets:socket-close (kb-listener kb)))
      (setf (kb-listener kb) nil))
    (when (and (kb-socket-path kb) (probe-file (kb-socket-path kb)))
      (ignore-errors (delete-file (kb-socket-path kb))))
    (bt:with-lock-held ((kb-lock kb))
      (unless (kb-closed-p kb)
        (ignore-errors (kb-persist-state-unlocked kb))
        (vg-close-store (kb-vg-graph kb))
        (setf (kb-vg-graph kb) nil
              (kb-closed-p kb) t))))
  t)

(defun kb-backup (kb backup-dir)
  "Create a consistent backup of KB into BACKUP-DIR."
  (let ((dest (string-right-trim "/" (namestring backup-dir))))
    (ensure-directories-exist (format nil "~a/.keep" dest))
    (bt:with-lock-held ((kb-lock kb))
      (kb-persist-state-unlocked kb)
      (let ((src (kb-snapshot-path (kb-store-dir kb)))
            (dst (kb-snapshot-path dest)))
        (when (probe-file src)
          (uiop:copy-file src dst)))
      (when (and (kb-vg-graph kb) (find-package :graph-db))
        (let ((backup-fn (find-symbol "BACKUP" :graph-db)))
          (when (and backup-fn (fboundp backup-fn))
            (ignore-errors (funcall backup-fn (kb-vg-graph kb) (format nil "~a/vg-backup/" dest)))))))
    dest))

(defun kb-restore (backup-dir target-dir &key (domain "default") (use-vg t))
  "Restore a KB backup from BACKUP-DIR into fresh TARGET-DIR and return an opened KB-SERVICE."
  (let ((src (kb-snapshot-path (string-right-trim "/" (namestring backup-dir))))
        (dst-dir (string-right-trim "/" (namestring target-dir))))
    (unless (probe-file src)
      (contract-fail :unavailable "KB backup snapshot missing at ~a." src))
    (ensure-directories-exist (format nil "~a/.keep" dst-dir))
    (uiop:copy-file src (kb-snapshot-path dst-dir))
    (open-kb-service dst-dir :domain domain :use-vg use-vg)))

;;; ----------------------------------------------------------------------------
;;; Visibility & disclosure rules
;;; ----------------------------------------------------------------------------

(defun make-client-context (&key (actor "local-user") (project "default") (domain "default")
                                 allowed-projects (visibility :project)
                                 (provider-disclosable nil) (for-provider nil)
                                 (origin "direct"))
  "Construct connection/adapter-derived security context. Callers never supply these fields."
  (list :actor actor
        :project project
        :domain domain
        :allowed-projects (or allowed-projects (list project))
        :visibility visibility
        :provider-disclosable (not (null provider-disclosable))
        :for-provider (not (null for-provider))
        :origin origin))

(defun item-visible-p (item ctx)
  "Return T when ITEM (claim, event, proposal, dispute) is visible under connection context CTX.
Enforces domain match, project/visibility scope, AND provider disclosure boundary:
a local user seeing a local-only item NEVER implies a model provider may see it."
  (let ((item-domain (or (getf item :domain) "default"))
        (ctx-domain (or (getf ctx :domain) "default"))
        (item-project (getf item :project))
        (item-vis (or (getf item :visibility) :project))
        (allowed (getf ctx :allowed-projects))
        (for-provider (getf ctx :for-provider))
        (prov-ok (getf item :provider-disclosable)))
    (and (string= item-domain ctx-domain)
         (or (not for-provider) (not (null prov-ok)))
         (case item-vis
           (:domain t)
           (:project (or (null item-project)
                         (member item-project allowed :test #'string=)))
           (:private (and (equal (getf item :actor) (getf ctx :actor))
                          (or (null item-project)
                              (member item-project allowed :test #'string=))))
           (otherwise nil)))))

;;; ----------------------------------------------------------------------------
;;; Reply builders & monotonic event emission
;;; ----------------------------------------------------------------------------

(defun kb-ok-reply (request-id revision data)
  (json-object "v" 1 "request" (or request-id "") "revision" revision "data" data))

(defun kb-error-reply (request-id code message)
  (let ((code-str (string-downcase (princ-to-string code))))
    (json-object "v" 1
                 "request" (or request-id "")
                 "error" (json-object "code" code-str "message" (princ-to-string message)))))

(defun kb-append-event-unlocked (kb op ctx payload)
  "Allocate the next strictly monotonic sequence number and record an immutable event."
  (let* ((next-seq (incf (kb-seq kb)))
         (ev (list :seq next-seq
                   :op op
                   :at (iso-timestamp)
                   :domain (kb-domain kb)
                   :project (getf ctx :project)
                   :actor (getf ctx :actor)
                   :visibility (or (getf ctx :visibility) :project)
                   :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                   :payload payload)))
    (push ev (kb-events kb))
    ;; Trim oldest events if history cap exceeded and advance min-seq for expiry detection
    (when (> (length (kb-events kb)) (kb-max-history kb))
      (let* ((kept (subseq (kb-events kb) 0 (kb-max-history kb)))
             (oldest (car (last kept))))
        (setf (kb-events kb) kept
              (kb-min-seq kb) (max (kb-min-seq kb) (1- (getf oldest :seq))))))
    ev))

(defun kb-expire-history-before (kb seq-threshold)
  "Compact/expire change history with seq <= SEQ-THRESHOLD (for cursor expiry management & tests)."
  (bt:with-lock-held ((kb-lock kb))
    (setf (kb-events kb)
          (remove-if (lambda (ev) (<= (getf ev :seq) seq-threshold)) (kb-events kb))
          (kb-min-seq kb) (max (kb-min-seq kb) seq-threshold))
    (kb-persist-state-unlocked kb)
    (kb-min-seq kb)))

(defun kb-dedup-key (ctx request-id)
  (format nil "~a|~a" (or (getf ctx :actor) "anon") request-id))

(defun kb-check-dedup-unlocked (kb ctx request-id digest)
  "Check actor+request deduplication table.
Returns (VALUES :NEW NIL), (VALUES :REPLAY REPLY-TABLE), or (VALUES :CONFLICT NIL)."
  (if (and (stringp request-id) (plusp (length request-id)))
      (let ((entry (gethash (kb-dedup-key ctx request-id) (kb-dedup kb))))
        (cond
          ((null entry) (values :new nil))
          ((string= (getf entry :digest) digest)
           (values :replay (json:parse (getf entry :reply))))
          (t (values :conflict nil))))
      (values :new nil)))

(defun kb-store-dedup-unlocked (kb ctx request-id digest reply-table)
  "Atomically store deduplication record alongside the committed mutation."
  (when (and (stringp request-id) (plusp (length request-id)))
    (setf (gethash (kb-dedup-key ctx request-id) (kb-dedup kb))
          (list :digest digest :reply (json:stringify reply-table)))))

(defun claim->json (claim &key (compact t))
  "Serialize internal claim plist into a bounded JSON object."
  (json-object
   "id" (getf claim :id)
   "claimKey" (or (getf claim :claim-key) "")
   "subject" (if compact (compact-term (getf claim :subject)) (getf claim :subject))
   "predicate" (if compact (compact-term (getf claim :predicate)) (getf claim :predicate))
   "object" (let ((o (getf claim :object)))
              (cond ((typed-literal-p o) (serialize-rdf-term o :compact compact))
                    ((stringp o) (if compact (compact-term o) o))
                    (t (princ-to-string o))))
   "source" (or (getf claim :source) "")
   "revision" (or (getf claim :revision) "")
   "environment" (or (getf claim :environment) "")
   "attempt" (or (getf claim :attempt) "")
   "project" (or (getf claim :project) "")
   "standing" (string-downcase (symbol-name (or (getf claim :standing) :observed)))
   "current" (if (getf claim :retracted-p) nil t)
   "ruleId" (or (getf claim :rule-id) "")
   "ruleVersion" (or (getf claim :rule-version) 0)
   "premises" (coerce (or (getf claim :premises) nil) 'vector)
   "recordedAt" (or (getf claim :recorded-at) "")
   "validAt" (or (getf claim :at) "")
   "seq" (or (getf claim :seq) 0)))

(defun dispute->json (w)
  (json-object "id" (getf w :id)
               "reason" (getf w :reason)
               "claims" (coerce (getf w :claims) 'vector)
               "subject" (or (getf w :subject) "")
               "predicate" (compact-term (or (getf w :predicate) "earl:outcome"))
               "revision" (or (getf w :revision) "")
               "environment" (or (getf w :environment) "")))

;;; ----------------------------------------------------------------------------
;;; Core KB operations
;;; ----------------------------------------------------------------------------

(defun kb-op-observe (kb req ctx)
  (let* ((req-id (gethash "request" req))
         (obs (validate-observation req :project (getf ctx :project)))
         (digest (getf obs :digest)))
    (bt:with-lock-held ((kb-lock kb))
      (multiple-value-bind (status cached) (kb-check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from kb-op-observe cached))
        (when (eq status :conflict)
          (return-from kb-op-observe
            (kb-error-reply req-id :conflict "Request ID reused with different payload."))))
      (let* ((claim-id (format nil "c~d" (1+ (hash-table-count (kb-claims kb)))))
             (claim (list :id claim-id
                          :claim-key (getf obs :claim-key)
                          :subject (getf obs :subject)
                          :predicate (getf obs :predicate)
                          :object (getf obs :object)
                          :object-term (getf obs :object-term)
                          :source (getf obs :source)
                          :revision (getf obs :revision)
                          :environment (getf obs :environment)
                          :attempt (getf obs :attempt)
                          :at (getf obs :at)
                          :recorded-at (iso-timestamp)
                          :actor (getf ctx :actor)
                          :project (getf ctx :project)
                          :domain (kb-domain kb)
                          :origin (getf ctx :origin)
                          :visibility (or (getf ctx :visibility) :project)
                          :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                          :standing :observed
                          :retracted-p nil
                          :premises nil
                          :rule-id nil
                          :rule-version nil))
             (new-disputes nil))
        ;; Detect incompatible reports for same exact result
        (maphash (lambda (other-id other)
                   (declare (ignore other-id))
                   (when (and (not (getf other :retracted-p))
                              (string= (or (getf other :domain) "default") (kb-domain kb)))
                     (let ((w (detect-outcome-dispute claim other)))
                       (when w
                         (setf (getf w :domain) (kb-domain kb)
                               (getf w :project) (getf ctx :project)
                               (getf w :visibility) (or (getf ctx :visibility) :project)
                               (getf w :provider-disclosable)
                               (and (getf claim :provider-disclosable)
                                    (getf other :provider-disclosable)))
                         (setf (gethash (getf w :id) (kb-disputes kb)) w)
                         (push (getf w :id) new-disputes)))))
                 (kb-claims kb))
        (let* ((ev (kb-append-event-unlocked kb "observe" ctx (list :claim claim-id :disputes new-disputes)))
               (seq (getf ev :seq)))
          (setf (getf claim :seq) seq
                (gethash claim-id (kb-claims kb)) claim)
          (push claim-id (kb-claim-order kb))
          (vg-mirror-claim (kb-vg-graph kb) claim)
          (let ((reply (kb-ok-reply req-id seq
                                    (json-object "claim" claim-id
                                                 "disputes" (coerce (nreverse new-disputes) 'vector)))))
            (kb-store-dedup-unlocked kb ctx req-id digest reply)
            (kb-persist-state-unlocked kb)
            reply))))))

(defun kb-op-retract (kb req ctx)
  (let* ((req-id (gethash "request" req))
         (data (or (gethash "data" req) (json-object)))
         (claim-id (gethash "claim" data))
         (reason (or (gethash "reason" data) "retracted"))
         (digest (canonical-payload-digest data)))
    (unless (and (stringp claim-id) (plusp (length claim-id)))
      (return-from kb-op-retract (kb-error-reply req-id :invalid "retract requires data.claim.")))
    (bt:with-lock-held ((kb-lock kb))
      (multiple-value-bind (status cached) (kb-check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from kb-op-retract cached))
        (when (eq status :conflict)
          (return-from kb-op-retract
            (kb-error-reply req-id :conflict "Request ID reused with different payload."))))
      (let ((claim (gethash claim-id (kb-claims kb))))
        (unless (and claim (item-visible-p claim ctx))
          (return-from kb-op-retract (kb-error-reply req-id :invalid "Unknown or inaccessible claim.")))
        (setf (getf claim :retracted-p) t
              (getf claim :retracted-at) (iso-timestamp)
              (getf claim :retract-reason) reason)
        (let* ((ev (kb-append-event-unlocked kb "retract" ctx (list :claim claim-id :reason reason)))
               (reply (kb-ok-reply req-id (getf ev :seq) (json-object "claim" claim-id "retracted" t))))
          (kb-store-dedup-unlocked kb ctx req-id digest reply)
          (kb-persist-state-unlocked kb)
          reply)))))

(defun kb-op-lookup (kb req ctx)
  (let* ((req-id (gethash "request" req))
         (data (or (gethash "data" req) (json-object)))
         (subj (gethash "subject" data))
         (pred (let ((p (gethash "predicate" data)))
                 (when (and (stringp p) (plusp (length p)))
                   (if (position #\: p) (expand-term p) p))))
         (obj (let ((o (gethash "object" data)))
                (when (and (stringp o) (plusp (length o)))
                  (if (position #\: o) (expand-term o) o))))
         (project (gethash "project" data))
         (revision (gethash "revision" data))
         (environment (gethash "environment" data))
         (include-retracted (not (null (gethash "includeRetracted" data))))
         (raw-limit (or (gethash "limit" data) 50))
         (limit (min (max 1 (if (integerp raw-limit) raw-limit 50)) 200)))
    (bt:with-lock-held ((kb-lock kb))
      (let ((matches nil)
            (truncated nil))
        (dolist (cid (kb-claim-order kb))
          (let ((c (gethash cid (kb-claims kb))))
            (when (and c
                       (item-visible-p c ctx)
                       (or include-retracted (not (getf c :retracted-p)))
                       (or (null subj) (string= subj (getf c :subject))
                           (string= subj (compact-term (getf c :subject))))
                       (or (null pred) (string= pred (getf c :predicate)))
                       (or (null obj) (equal obj (getf c :object)))
                       (or (null project) (equal project (getf c :project)))
                       (or (null revision) (equal revision (getf c :revision)))
                       (or (null environment) (equal environment (getf c :environment))))
              (if (< (length matches) limit)
                  (push (claim->json c) matches)
                  (progn (setf truncated t) (return))))))
        (kb-ok-reply req-id (kb-seq kb)
                     (json-object "claims" (coerce (nreverse matches) 'vector)
                                  "truncated" (if truncated t nil)))))))

(defun kb-op-explain (kb req ctx)
  (let* ((req-id (gethash "request" req))
         (data (or (gethash "data" req) (json-object)))
         (claim-id (gethash "claim" data))
         (expand-p (not (null (gethash "expand" data)))))
    (unless (and (stringp claim-id) (plusp (length claim-id)))
      (return-from kb-op-explain (kb-error-reply req-id :invalid "explain requires data.claim.")))
    (bt:with-lock-held ((kb-lock kb))
      (let ((claim (gethash claim-id (kb-claims kb))))
        (unless (and claim (item-visible-p claim ctx))
          (return-from kb-op-explain (kb-error-reply req-id :invalid "Unknown or inaccessible claim.")))
        (let* ((disputes nil)
               (res (json-object "conclusion" (claim->json claim)
                                 "expanded" (if expand-p t nil))))
          (maphash (lambda (wid w)
                     (declare (ignore wid))
                     (when (and (member claim-id (getf w :claims) :test #'string=)
                                (item-visible-p w ctx))
                       (push (dispute->json w) disputes)))
                   (kb-disputes kb))
          (setf (gethash "disputed" res) (if disputes t nil))
          (when expand-p
            (let ((premises (loop for pid in (getf claim :premises)
                                  for pc = (gethash pid (kb-claims kb))
                                  when (and pc (item-visible-p pc ctx))
                                    collect (claim->json pc))))
              (setf (gethash "premises" res) (coerce premises 'vector)
                    (gethash "disputes" res) (coerce disputes 'vector)
                    (gethash "rule" res) (json-object "id" (or (getf claim :rule-id) "")
                                                      "version" (or (getf claim :rule-version) 0)))))
          (kb-ok-reply req-id (kb-seq kb) res))))))

(defun kb-op-changes (kb req ctx)
  (let* ((req-id (gethash "request" req))
         (data (or (gethash "data" req) (json-object)))
         (since (or (gethash "since" data) 0))
         (raw-limit (or (gethash "limit" data) 100))
         (limit (min (max 1 (if (integerp raw-limit) raw-limit 100)) 500)))
    (unless (and (integerp since) (>= since 0))
      (return-from kb-op-changes (kb-error-reply req-id :invalid "changes data.since must be a non-negative integer.")))
    (bt:with-lock-held ((kb-lock kb))
      ;; Signal cursor expiry and provide a consistent resync snapshot!
      (when (< since (kb-min-seq kb))
        (let ((snap-claims nil))
          (dolist (cid (reverse (kb-claim-order kb)))
            (let ((c (gethash cid (kb-claims kb))))
              (when (and c (not (getf c :retracted-p)) (item-visible-p c ctx))
                (push (claim->json c) snap-claims))))
          (return-from kb-op-changes
            (json-object "v" 1
                         "request" (or req-id "")
                         "revision" (kb-seq kb)
                         "error" (json-object "code" "cursor_expired"
                                              "message" (format nil "Cursor ~d expired (min retained ~d); resynchronize from snapshot."
                                                                since (kb-min-seq kb)))
                         "data" (json-object "snapshotSeq" (kb-seq kb)
                                             "claims" (coerce (nreverse snap-claims) 'vector))))))
      (let* ((ordered (reverse (kb-events kb)))
             (eligible (remove-if-not (lambda (ev)
                                        (and (> (getf ev :seq) since)
                                             (item-visible-p ev ctx)))
                                      ordered))
             (page (if (> (length eligible) limit) (subseq eligible 0 limit) eligible))
             (has-more (> (length eligible) limit))
             (next-cursor (if page (getf (car (last page)) :seq) (max since (kb-seq kb))))
             (rendered
               (coerce
                (loop for ev in page
                      collect (json-object "seq" (getf ev :seq)
                                           "op" (getf ev :op)
                                           "at" (getf ev :at)
                                           "project" (or (getf ev :project) "")
                                           "claim" (or (getf (getf ev :payload) :claim) "")
                                           "attempt" (or (getf (getf ev :payload) :attempt) "")
                                           "status" (or (getf (getf ev :payload) :status) "")))
                'vector)))
        (kb-ok-reply req-id (kb-seq kb)
                     (json-object "events" rendered
                                  "nextCursor" next-cursor
                                  "hasMore" (if has-more t nil)
                                  "latestSeq" (kb-seq kb)))))))

(defun kb-op-propose (kb req ctx)
  (let* ((req-id (gethash "request" req))
         (data (or (gethash "data" req) (json-object)))
         (kind (or (gethash "kind" data) "rule"))
         (payload (gethash "payload" data))
         (scope (or (gethash "scope" data) (getf ctx :project)))
         (rationale (or (gethash "rationale" data) ""))
         (digest (canonical-payload-digest data)))
    (unless (hash-table-p payload)
      (return-from kb-op-propose (kb-error-reply req-id :invalid "propose requires object data.payload.")))
    (cond
      ((string= kind "rule") (validate-rule-fixture payload))
      ((string= kind "plan") (validate-plan payload))
      ((member kind '("hypothesis" "axiom" "followup") :test #'string=) nil)
      (t (return-from kb-op-propose (kb-error-reply req-id :unsupported (format nil "Unsupported proposal kind ~s." kind)))))
    (bt:with-lock-held ((kb-lock kb))
      (multiple-value-bind (status cached) (kb-check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from kb-op-propose cached))
        (when (eq status :conflict)
          (return-from kb-op-propose (kb-error-reply req-id :conflict "Request ID reused with different payload."))))
      (let* ((pid (format nil "prop-~d" (1+ (hash-table-count (kb-proposals kb)))))
             (ev (kb-append-event-unlocked kb "propose" ctx (list :proposal pid :kind kind)))
             (prop (list :id pid
                         :kind kind
                         :payload-json (json:stringify payload)
                         :scope scope
                         :rationale rationale
                         :status :proposed
                         :actor (getf ctx :actor)
                         :project (getf ctx :project)
                         :domain (kb-domain kb)
                         :visibility (or (getf ctx :visibility) :project)
                         :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                         :seq (getf ev :seq)
                         :at (getf ev :at))))
        (setf (gethash pid (kb-proposals kb)) prop)
        (when (string= kind "plan")
          (let ((plan-key (format nil "~a@~d" (gethash "plan" payload) (gethash "version" payload))))
            (setf (gethash plan-key (kb-plans kb)) prop)))
        (let ((reply (kb-ok-reply req-id (getf ev :seq)
                                  (json-object "proposal" pid "kind" kind "status" "proposed"))))
          (kb-store-dedup-unlocked kb ctx req-id digest reply)
          (kb-persist-state-unlocked kb)
          reply)))))

(defun kb-op-claim (kb req ctx)
  "Atomically claim work ID, create attempt with version 1, and reserve durable budget."
  (let* ((req-id (gethash "request" req))
         (data (or (gethash "data" req) (json-object)))
         (work-id (gethash "workId" data))
         (attempt-id (or (gethash "attempt" data) (format nil "att-~d-~d" (get-universal-time) (random 100000))))
         (run-id (or (gethash "run" data) "run-default"))
         (exclusive (if (nth-value 1 (gethash "exclusive" data)) (not (null (gethash "exclusive" data))) t))
         (replicate (not (null (gethash "replicate" data))))
         (input-digest (or (gethash "inputDigest" data) ""))
         (check-name (or (gethash "check" data) ""))
         (role (or (gethash "role" data) "investigator"))
         (budget-obj (gethash "budget" data))
         (run-cap-obj (gethash "runBudget" data))
         (digest (canonical-payload-digest data)))
    (unless (and (stringp work-id) (plusp (length work-id)))
      (return-from kb-op-claim (kb-error-reply req-id :invalid "claim requires data.workId.")))
    (bt:with-lock-held ((kb-lock kb))
      (multiple-value-bind (status cached) (kb-check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from kb-op-claim cached))
        (when (eq status :conflict)
          (return-from kb-op-claim (kb-error-reply req-id :conflict "Request ID reused with different payload."))))
      ;; Exclusive work ownership conflict check
      (when (and exclusive (not replicate))
        (let* ((existing-aid (gethash work-id (kb-work-owners kb)))
               (existing (and existing-aid (gethash existing-aid (kb-attempts kb)))))
          (when (and existing (member (getf existing :status) '(:active :completed)))
            (return-from kb-op-claim
              (kb-error-reply req-id :conflict
                              (format nil "Work ~a already owned by attempt ~a (~a)."
                                      work-id existing-aid (getf existing :status)))))))
      ;; Reuse pending investigation with identical (input_digest, check) unless replication requested
      (when (and (not replicate) (plusp (length input-digest)) (plusp (length check-name)))
        (let* ((dk (format nil "~a|~a" input-digest check-name))
               (pending-aid (gethash dk (kb-pending-digests kb)))
               (pending (and pending-aid (gethash pending-aid (kb-attempts kb)))))
          (when (and pending (eq (getf pending :status) :active))
            (let ((reply (kb-ok-reply req-id (kb-seq kb)
                                      (json-object "attempt" pending-aid
                                                   "workId" (getf pending :work-id)
                                                   "version" (getf pending :version)
                                                   "reused" t))))
              (kb-store-dedup-unlocked kb ctx req-id digest reply)
              (kb-persist-state-unlocked kb)
              (return-from kb-op-claim reply)))))
      ;; Ensure/check durable run budget reservation
      (let* ((run-b (or (gethash run-id (kb-run-budgets kb))
                        (let ((b (list :run-id run-id
                                       :max-calls (and (hash-table-p run-cap-obj) (gethash "calls" run-cap-obj))
                                       :max-usd (and (hash-table-p run-cap-obj)
                                                     (realp (gethash "usd" run-cap-obj))
                                                     (coerce (gethash "usd" run-cap-obj) 'double-float))
                                       :calls-used 0 :calls-reserved 0
                                       :usd-used 0.0d0 :usd-reserved 0.0d0)))
                          (setf (gethash run-id (kb-run-budgets kb)) b)
                          b)))
             (req-calls (or (and (hash-table-p budget-obj) (gethash "reserveCalls" budget-obj)) 1))
             (req-usd (if (and (hash-table-p budget-obj) (realp (gethash "reserveUsd" budget-obj)))
                          (coerce (gethash "reserveUsd" budget-obj) 'double-float)
                          0.0d0)))
        (when (and (getf run-b :max-calls)
                   (> (+ (getf run-b :calls-used) (getf run-b :calls-reserved) req-calls)
                      (getf run-b :max-calls)))
          (return-from kb-op-claim
            (kb-error-reply req-id :limit (format nil "Run ~a call budget exhausted." run-id))))
        (when (and (getf run-b :max-usd)
                   (> (+ (getf run-b :usd-used) (getf run-b :usd-reserved) req-usd)
                      (+ (getf run-b :max-usd) 1.0d-12)))
          (return-from kb-op-claim
            (kb-error-reply req-id :limit (format nil "Run ~a USD budget exhausted." run-id))))
        ;; Atomically commit claim, attempt, and budget reservation together
        (when (gethash attempt-id (kb-attempts kb))
          (return-from kb-op-claim
            (kb-error-reply req-id :conflict (format nil "Attempt ID ~a already exists." attempt-id))))
        (incf (getf run-b :calls-reserved) req-calls)
        (incf (getf run-b :usd-reserved) req-usd)
        (let* ((ev (kb-append-event-unlocked kb "claim" ctx
                                             (list :work-id work-id :attempt attempt-id
                                                   :run run-id :status "active")))
               (att (list :id attempt-id
                          :work-id work-id
                          :run-id run-id
                          :owner (getf ctx :actor)
                          :project (getf ctx :project)
                          :domain (kb-domain kb)
                          :visibility (or (getf ctx :visibility) :project)
                          :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                          :role role
                          :input-digest input-digest
                          :check check-name
                          :exclusive exclusive
                          :replicate replicate
                          :version 1
                          :status :active
                          :reserved-calls req-calls
                          :reserved-usd req-usd
                          :used-calls 0
                          :used-usd 0.0d0
                          :result nil
                          :hypothesis-truth :unknown
                          :started-at (getf ev :at)
                          :updated-at (getf ev :at)
                          :seq (getf ev :seq))))
          (setf (gethash attempt-id (kb-attempts kb)) att)
          (when (and exclusive (not replicate))
            (setf (gethash work-id (kb-work-owners kb)) attempt-id))
          (when (and (plusp (length input-digest)) (plusp (length check-name)))
            (setf (gethash (format nil "~a|~a" input-digest check-name) (kb-pending-digests kb))
                  attempt-id))
          (let ((reply (kb-ok-reply req-id (getf ev :seq)
                                    (json-object "attempt" attempt-id
                                                 "workId" work-id
                                                 "version" 1
                                                 "reused" nil))))
            (kb-store-dedup-unlocked kb ctx req-id digest reply)
            (kb-persist-state-unlocked kb)
            reply))))))

(defun kb-op-report (kb req ctx)
  "Report completion/status for an active attempt with optimistic concurrency (expectedVersion)."
  (let* ((req-id (gethash "request" req))
         (data (or (gethash "data" req) (json-object)))
         (attempt-id (gethash "attempt" data))
         (expected-ver (gethash "expectedVersion" data))
         (job-status (or (gethash "status" data) "completed"))
         (hypothesis-truth (or (gethash "hypothesisTruth" data) "open"))
         (used-calls (or (gethash "calls" data) 0))
         (used-usd (if (realp (gethash "usd" data)) (coerce (gethash "usd" data) 'double-float) 0.0d0))
         (summary (or (gethash "summary" data) ""))
         (digest (canonical-payload-digest data)))
    (unless (and (stringp attempt-id) (integerp expected-ver))
      (return-from kb-op-report
        (kb-error-reply req-id :invalid "report requires data.attempt and integer data.expectedVersion.")))
    (bt:with-lock-held ((kb-lock kb))
      (multiple-value-bind (status cached) (kb-check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from kb-op-report cached))
        (when (eq status :conflict)
          (return-from kb-op-report (kb-error-reply req-id :conflict "Request ID reused with different payload."))))
      (let ((att (gethash attempt-id (kb-attempts kb))))
        (unless (and att (item-visible-p att ctx))
          (return-from kb-op-report (kb-error-reply req-id :invalid "Unknown or inaccessible attempt.")))
        (unless (eq (getf att :status) :active)
          (return-from kb-op-report
            (kb-error-reply req-id :conflict
                            (format nil "Attempt ~a is no longer active (status ~a)." attempt-id (getf att :status)))))
        (unless (= (getf att :version) expected-ver)
          (return-from kb-op-report
            (kb-error-reply req-id :conflict
                            (format nil "Stale completion for ~a: expected version ~d, current ~d."
                                    attempt-id expected-ver (getf att :version)))))
        ;; Reconcile durable run budget
        (let ((run-b (gethash (getf att :run-id) (kb-run-budgets kb)))
              (res-c (getf att :reserved-calls))
              (res-u (getf att :reserved-usd)))
          (when run-b
            (decf (getf run-b :calls-reserved) res-c)
            (decf (getf run-b :usd-reserved) res-u)
            (let ((eff-c (if (string= job-status "unknown") res-c (max used-calls 0)))
                  (eff-u (if (string= job-status "unknown") res-u used-usd)))
              (incf (getf run-b :calls-used) eff-c)
              (incf (getf run-b :usd-used) eff-u))))
        ;; Release exclusive owner lock on non-completed failure/cancel so retry can reclaim
        (let ((status-kw (intern (string-upcase job-status) :keyword)))
          (setf (getf att :status) status-kw
                (getf att :version) (1+ (getf att :version))
                (getf att :hypothesis-truth) hypothesis-truth
                (getf att :used-calls) used-calls
                (getf att :used-usd) used-usd
                (getf att :result) summary
                (getf att :updated-at) (iso-timestamp))
          (when (and (not (eq status-kw :completed))
                     (equal (gethash (getf att :work-id) (kb-work-owners kb)) attempt-id))
            (remhash (getf att :work-id) (kb-work-owners kb)))
          (let ((dk (format nil "~a|~a" (getf att :input-digest) (getf att :check))))
            (when (equal (gethash dk (kb-pending-digests kb)) attempt-id)
              (remhash dk (kb-pending-digests kb))))
          (let* ((ev (kb-append-event-unlocked kb "report" ctx
                                               (list :attempt attempt-id
                                                     :work-id (getf att :work-id)
                                                     :status job-status
                                                     :hypothesis-truth hypothesis-truth)))
                 (reply (kb-ok-reply req-id (getf ev :seq)
                                     (json-object "attempt" attempt-id
                                                  "version" (getf att :version)
                                                  "status" job-status
                                                  "hypothesisTruth" hypothesis-truth))))
            (kb-store-dedup-unlocked kb ctx req-id digest reply)
            (kb-persist-state-unlocked kb)
            reply))))))

(defun kb-op-status (kb req ctx)
  "Return consistent status snapshot at current seq for attempts, owners, checks, and aggregates."
  (let ((req-id (gethash "request" req)))
    (bt:with-lock-held ((kb-lock kb))
      (let ((attempts-vec nil)
            (visible-claims 0)
            (visible-disputes 0))
        (maphash (lambda (cid c)
                   (declare (ignore cid))
                   (when (and (not (getf c :retracted-p)) (item-visible-p c ctx))
                     (incf visible-claims)))
                 (kb-claims kb))
        (maphash (lambda (wid w)
                   (declare (ignore wid))
                   (when (item-visible-p w ctx)
                     (incf visible-disputes)))
                 (kb-disputes kb))
        (maphash (lambda (aid att)
                   (declare (ignore aid))
                   (when (item-visible-p att ctx)
                     (push (json-object "attempt" (getf att :id)
                                        "workId" (getf att :work-id)
                                        "owner" (getf att :owner)
                                        "role" (getf att :role)
                                        "status" (string-downcase (symbol-name (getf att :status)))
                                        "hypothesisTruth" (or (getf att :hypothesis-truth) "open")
                                        "check" (or (getf att :check) "")
                                        "version" (getf att :version)
                                        "updatedAt" (getf att :updated-at))
                           attempts-vec)))
                 (kb-attempts kb))
        (setf attempts-vec (sort attempts-vec #'string< :key (lambda (x) (gethash "attempt" x))))
        (kb-ok-reply req-id (kb-seq kb)
                     (json-object "seq" (kb-seq kb)
                                  "domain" (kb-domain kb)
                                  "claimsCount" visible-claims
                                  "disputesCount" visible-disputes
                                  "attempts" (coerce attempts-vec 'vector)))))))

(defun kb-handle-request (kb req-or-json ctx)
  "Dispatch one v1 KB request (JSON string or hash-table) under connection context CTX."
  (handler-case
      (let ((req (if (stringp req-or-json)
                     (parse-bounded-json req-or-json)
                     req-or-json)))
        (unless (hash-table-p req)
          (return-from kb-handle-request (kb-error-reply "" :invalid "Request must be a JSON object.")))
        (let ((op (gethash "op" req))
              (req-id (gethash "request" req)))
          (unless (eql (gethash "v" req) 1)
            (return-from kb-handle-request
              (kb-error-reply req-id :unsupported (format nil "Unsupported protocol version ~s." (gethash "v" req)))))
          (cond
            ((equal op "observe") (kb-op-observe kb req ctx))
            ((equal op "retract") (kb-op-retract kb req ctx))
            ((equal op "lookup")  (kb-op-lookup kb req ctx))
            ((equal op "explain") (kb-op-explain kb req ctx))
            ((equal op "changes") (kb-op-changes kb req ctx))
            ((equal op "propose") (kb-op-propose kb req ctx))
            ((equal op "claim")   (kb-op-claim kb req ctx))
            ((equal op "report")  (kb-op-report kb req ctx))
            ((equal op "status")  (kb-op-status kb req ctx))
            (t (kb-error-reply req-id :unsupported (format nil "Unknown KB operation ~s." op))))))
    (contract-error (c)
      (kb-error-reply "" (contract-error-code c) (princ-to-string c)))
    (error (c)
      (kb-error-reply "" :invalid (princ-to-string c)))))

;;; ----------------------------------------------------------------------------
;;; Private Unix domain socket NDJSON server & client
;;; ----------------------------------------------------------------------------

(defun start-kb-socket-server (kb &key socket-path default-context)
  "Start a private NDJSON Unix domain socket listener for KB on SOCKET-PATH."
  (let* ((path (or socket-path (kb-socket-default-path (kb-store-dir kb))))
         (ctx (or default-context (make-client-context :domain (kb-domain kb))))
         (listener (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
    (when (probe-file path) (delete-file path))
    (sb-bsd-sockets:socket-bind listener path)
    (ignore-errors (posix:chmod path #o600))
    (sb-bsd-sockets:socket-listen listener 16)
    (setf (kb-socket-path kb) path
          (kb-listener kb) listener
          (kb-running-p kb) t)
    (setf (kb-server-thread kb)
          (bt:make-thread
           (lambda ()
             (loop while (kb-running-p kb)
                   do (let ((sock (handler-case (sb-bsd-sockets:socket-accept listener)
                                    (error () nil))))
                        (when sock
                          (bt:make-thread
                           (lambda ()
                             (let ((stream (socket-stream sock)))
                               (unwind-protect
                                    (loop for line = (ignore-errors (read-line stream nil :eof))
                                          until (or (null line) (eq line :eof))
                                          when (plusp (length (string-trim '(#\Space #\Tab #\Return) line)))
                                            do (let ((reply (kb-handle-request kb line ctx)))
                                                 (json:stringify reply :stream stream)
                                                 (terpri stream)
                                                 (finish-output stream)))
                                 (ignore-errors (close stream))
                                 (ignore-errors (sb-bsd-sockets:socket-close sock)))))
                           :name "cl-ag-kb-client")))))
           :name "cl-ag-kb-server"))
    path))

(defun kb-socket-call (socket-path request-table)
  "Send one bounded NDJSON request to KB Unix socket at SOCKET-PATH and return the decoded reply."
  (let ((sock (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
    (handler-case
        (progn
          (sb-bsd-sockets:socket-connect sock socket-path)
          (let ((stream (socket-stream sock)))
            (unwind-protect
                 (progn
                   (json:stringify request-table :stream stream)
                   (terpri stream)
                   (finish-output stream)
                   (let ((line (read-line stream nil nil)))
                     (if line
                         (parse-bounded-json line)
                         (kb-error-reply (gethash "request" request-table) :unavailable "KB closed connection."))))
              (ignore-errors (close stream))
              (ignore-errors (sb-bsd-sockets:socket-close sock)))))
      (error ()
        (ignore-errors (sb-bsd-sockets:socket-close sock))
        (kb-error-reply (gethash "request" request-table) :unavailable "KB service offline.")))))

;;; ----------------------------------------------------------------------------
;;; Offline client queue & stale view handling
;;; ----------------------------------------------------------------------------

(defstruct (kb-offline-queue (:conc-name kb-queue-))
  "Local durable queue for observations when KB is offline; marks views stale and blocks new shared claims."
  (path "" :type string)
  (lock (bt:make-lock "cl-ag-kb-offline-queue"))
  (pending nil :type list) ; oldest-first list of JSON strings
  (stale-p nil :type boolean)
  (last-known-seq 0 :type integer))

(defun open-kb-offline-queue (path)
  "Open or load a local offline observation queue at PATH."
  (let ((q (make-kb-offline-queue :path (namestring path))))
    (when (probe-file path)
      (let ((data (ignore-errors
                    (with-open-file (in path :direction :input :external-format :utf-8)
                      (let ((*read-eval* nil)) (read in))))))
        (when (listp data)
          (setf (kb-queue-pending q) (getf data :pending)
                (kb-queue-stale-p q) (not (null (getf data :stale-p)))
                (kb-queue-last-known-seq q) (or (getf data :last-known-seq) 0)))))
    q))

(defun kb-queue-persist-unlocked (q)
  (ensure-directories-exist (kb-queue-path q))
  (with-open-file (out (kb-queue-path q) :direction :output :if-exists :supersede :external-format :utf-8)
    (with-standard-io-syntax
      (prin1 (list :pending (kb-queue-pending q)
                   :stale-p (kb-queue-stale-p q)
                   :last-known-seq (kb-queue-last-known-seq q))
             out)
      (terpri out))))

(defun kb-client-request (kb-or-socket-or-nil req ctx &key offline-queue)
  "Submit REQ to KB (in-process KB-SERVICE, Unix socket path, or NIL when offline).
When KB is offline:
  - 'observe' requests are queued locally in OFFLINE-QUEUE with their request ID for later replay,
    marking the local view stale.
  - 'claim' requests are refused with :UNAVAILABLE because a stale/offline view cannot assign shared work."
  (let* ((op (gethash "op" req))
         (req-id (gethash "request" req))
         (reply (cond
                  ((typep kb-or-socket-or-nil 'kb-service)
                   (if (kb-closed-p kb-or-socket-or-nil)
                       (kb-error-reply req-id :unavailable "KB service closed.")
                       (kb-handle-request kb-or-socket-or-nil req ctx)))
                  ((stringp kb-or-socket-or-nil)
                   (kb-socket-call kb-or-socket-or-nil req))
                  (t
                   (kb-error-reply req-id :unavailable "KB service offline.")))))
    (if (equal (json-get reply "error" "code") "unavailable")
        (progn
          (when offline-queue
            (bt:with-lock-held ((kb-queue-lock offline-queue))
              (setf (kb-queue-stale-p offline-queue) t)
              (when (equal op "observe")
                (setf (kb-queue-pending offline-queue)
                      (append (kb-queue-pending offline-queue) (list (json:stringify req)))))
              (kb-queue-persist-unlocked offline-queue)))
          (if (and offline-queue (equal op "observe"))
              (json-object "v" 1 "request" (or req-id "")
                           "queued" t "stale" t
                           "data" (json-object "queuedCount" (length (kb-queue-pending offline-queue))))
              (json-object "v" 1 "request" (or req-id "")
                           "stale" t
                           "error" (json-object "code" "unavailable"
                                                "message" "KB offline; stale view cannot assign new shared work."))))
        (progn
          (when (and offline-queue (integerp (gethash "revision" reply)))
            (bt:with-lock-held ((kb-queue-lock offline-queue))
              (setf (kb-queue-last-known-seq offline-queue) (gethash "revision" reply))))
          reply))))

(defun kb-flush-offline-queue (offline-queue kb-or-socket ctx)
  "Replay queued observations in FIFO order once KB is online; returns number replayed."
  (bt:with-lock-held ((kb-queue-lock offline-queue))
    (let ((remaining nil)
          (replayed 0))
      (dolist (raw (kb-queue-pending offline-queue))
        (let* ((req (parse-bounded-json raw))
               (rep (if (typep kb-or-socket 'kb-service)
                        (kb-handle-request kb-or-socket req ctx)
                        (kb-socket-call kb-or-socket req))))
          (if (equal (json-get rep "error" "code") "unavailable")
              (push raw remaining)
              (incf replayed))))
      (setf (kb-queue-pending offline-queue) (nreverse remaining)
            (kb-queue-stale-p offline-queue) (not (null remaining)))
      (kb-queue-persist-unlocked offline-queue)
      replayed)))
