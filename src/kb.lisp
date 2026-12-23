;;;; -*- mode: lisp -*-

(in-package #:cl-ag-kb)

;;; ============================================================================
;;; Shared Knowledge Base service (package :cl-ag-kb, nickname :kb)
;;; Pure S-expression core & Unix socket wire protocol (CL / Scheme / Elisp).
;;; JSON is used ONLY in HANDLE-JSON-REQUEST at external protocol boundaries.
;;; ============================================================================

(defvar *vg-schema-ready* nil
  "True once VivaceGraph claim/rule schema has been registered for :CL-AG-KB.")

(defun ensure-vg-schema ()
  "Register VivaceGraph claim, rule, and metadata record schemas for :CL-AG-KB.
Creates no live store handles and quiets VivaceGraph's 1Hz buffer-pool INFO log spam."
  (when (and (not *vg-schema-ready*)
             (find-package :graph-db)
             (find-package :graph-db.spacetime))
    (let ((log-pkg (find-package :log4cl)))
      (when log-pkg
        (let ((cfg (find-symbol "LOG-CONFIG" log-pkg)))
          (when (and cfg (fboundp cfg))
            (ignore-errors (funcall cfg :warn))))))
    (let ((meta (symbol-value (find-symbol "*SCHEMA-NODE-METADATA*" :graph-db))))
      (when (hash-table-p meta)
        (unless (gethash :cl-ag-kb meta)
          (eval `(,(find-symbol "DEF-VERTEX" :graph-db)
                  ,(intern "KB-RECORD" :cl-ag) ()
                  ((,(intern "RECORD-KIND" :cl-ag))
                   (,(intern "RECORD-KEY" :cl-ag) :type string)
                   (,(intern "PAYLOAD-SEXP" :cl-ag) :type string)
                   (,(intern "RECORD-SEQ" :cl-ag)))
                  :cl-ag-kb))
          (eval `(,(find-symbol "DEF-CLAIM-CLASSES" :graph-db.spacetime)
                  ,(intern "KB-CLAIM" :cl-ag) :cl-ag-kb))
          (when (find-package :graph-db.rules)
            (eval `(,(find-symbol "DEF-RULES-SCHEMA" :graph-db.rules) :cl-ag-kb))))))
    (setf *vg-schema-ready* t))
  *vg-schema-ready*)

(defun make-peer-origin-id (name)
  "Derive a deterministic 16-byte VivaceGraph peer origin ID from NAME."
  (let* ((octets (sb-ext:string-to-octets (string name) :external-format :utf-8))
         (digest (crypto:digest-sequence :sha256 octets))
         (id (make-array 16 :element-type '(unsigned-byte 8))))
    (replace id digest :end1 16 :end2 16)
    id))

(defun peer-origin-tag (origin-id)
  "Short 8-char lowercase hex tag for ORIGIN-ID (used to namespace local claim/event keys)."
  (if (and origin-id (>= (length origin-id) 4))
      (string-downcase (crypto:byte-array-to-hex-string (subseq origin-id 0 4)))
      "local"))

(defun default-host-origin-name ()
  (or (ignore-errors (machine-instance)) "local"))

(defun vg-open-graphs ()
  "Return a list of currently open VivaceGraph graph handles in this SBCL image."
  (when (find-package :graph-db)
    (let ((graphs-sym (find-symbol "*GRAPHS*" :graph-db))
          (open-fn (find-symbol "GRAPH-OPEN-P" :graph-db))
          (out nil))
      (when (and graphs-sym (boundp graphs-sym) (hash-table-p (symbol-value graphs-sym)))
        (maphash (lambda (k g)
                   (declare (ignore k))
                   (when (and g (or (null open-fn) (not (fboundp open-fn)) (ignore-errors (funcall open-fn g))))
                     (push g out)))
                 (symbol-value graphs-sym)))
      out)))

(defun vg-graph-name-in-use-p (name db-dir)
  "Return T when VivaceGraph NAME is currently held by an open graph at a different location than DB-DIR."
  (let* ((loc-fn (find-symbol "LOCATION" :graph-db))
         (name-fn (find-symbol "GRAPH-NAME" :graph-db))
         (target (namestring (uiop:ensure-directory-pathname db-dir))))
    (some (lambda (g)
            (and name-fn (fboundp name-fn)
                 (equal (funcall name-fn g) name)
                 (not (and loc-fn (fboundp loc-fn)
                           (equal (namestring (uiop:ensure-directory-pathname (funcall loc-fn g)))
                                  target)))))
          (vg-open-graphs))))

(defun vg-choose-graph-name (db-dir)
  "Choose :CL-AG-KB when free, or a deterministic per-directory keyword name when another KB store
is already open in the same SBCL image (avoiding VivaceGraph store-id collision)."
  (if (vg-graph-name-in-use-p :cl-ag-kb db-dir)
      (intern (format nil "CL-AG-KB-~a"
                      (string-upcase (subseq (cl-ag::sha256-hex (namestring (uiop:ensure-directory-pathname db-dir))) 0 12)))
              :keyword)
      :cl-ag-kb))

(defun vg-adopt-kb-schema (vg)
  "Ensure every node type registered under :CL-AG-KB is instantiated in VG's schema
(needed when VG uses a secondary graph name to coexist concurrently with another open KB store)."
  (when (and vg (find-package :graph-db))
    (let ((meta-sym (find-symbol "*SCHEMA-NODE-METADATA*" :graph-db))
          (ensure-fn (find-symbol "%ENSURE-TYPE-IN-STORE" :graph-db))
          (name-fn (find-symbol "NODE-TYPE-NAME" :graph-db))
          (parent-fn (find-symbol "NODE-TYPE-PARENT-TYPE" :graph-db)))
      (when (and meta-sym (boundp meta-sym) (hash-table-p (symbol-value meta-sym))
                 ensure-fn (fboundp ensure-fn)
                 name-fn (fboundp name-fn)
                 parent-fn (fboundp parent-fn))
        (dolist (m (gethash :cl-ag-kb (symbol-value meta-sym)))
          (ignore-errors
            (funcall ensure-fn (funcall name-fn m) (funcall parent-fn m) vg)))))))

(defun vg-open-store (store-dir &key peer-role origin-id peer-host
                                     replication-port replication-key
                                     (recover-dirty nil))
  "Open or create a VivaceGraph on-disk store under STORE-DIR/vg-db/.
When RECOVER-DIRTY is true (caller holds exclusive store lock), remove a stale .dirty marker
after STORE-NOT-CLOSED-CLEANLY-ERROR and let OPEN-GRAPH run crash recovery."
  (when (and (find-package :graph-db)
             (find-package :graph-db.spacetime))
    (ensure-vg-schema)
    (let* ((sys-dir (format nil "~a/vg-sys/" (string-right-trim "/" store-dir)))
           (db-dir (format nil "~a/vg-db/" (string-right-trim "/" store-dir)))
           (sys-sym (find-symbol "*SYSTEM-DIRECTORY*" :graph-db))
           (reg-sym (find-symbol "*TYPE-REGISTRY*" :graph-db))
           (sreg-sym (find-symbol "*STORE-REGISTRY*" :graph-db))
           (make-fn (find-symbol "MAKE-GRAPH" :graph-db))
           (open-fn (find-symbol "OPEN-GRAPH" :graph-db))
           (merge-fn (find-symbol "MAKE-MERGE-POLICY" :graph-db))
           (dirty-cond-sym (find-symbol "STORE-NOT-CLOSED-CLEANLY-ERROR" :graph-db))
           (dirty-file (format nil "~a.dirty" db-dir))
           (schema-file (format nil "~aschema.dat" db-dir))
           (peer-args
             (when peer-role
               (append
                (list :peer-role peer-role
                      :origin-id (or origin-id (make-peer-origin-id (default-host-origin-name)))
                      :peer-schema-version '(1 0)
                      :reference-classes (list (intern "KB-RECORD" :cl-ag)
                                               (intern "KB-CLAIM-BINARY" :cl-ag)))
                (when peer-host (list :peer-host peer-host))
                (when replication-port (list :replication-port replication-port))
                (when replication-key (list :replication-key replication-key))
                (when (and merge-fn (fboundp merge-fn))
                  (list :merge-policy (funcall merge-fn
                                               :field-bucket (lambda (type slot)
                                                               (declare (ignore type slot))
                                                               :lww))))))))
      (ensure-directories-exist (format nil "~a.keep" sys-dir))
      (ensure-directories-exist (format nil "~a.keep" db-dir))
      (let* ((open-graphs (vg-open-graphs))
             (graph-name (vg-choose-graph-name db-dir)))
        (unless open-graphs
          (setf (symbol-value sys-sym) sys-dir
                (symbol-value reg-sym) nil)
          (when (and sreg-sym (boundp sreg-sym))
            (setf (symbol-value sreg-sym) nil)))
        (labels ((open-existing ()
                   (apply open-fn graph-name db-dir :buffer-pool-size 500 peer-args)))
          (let ((vg (if (probe-file schema-file)
                        (handler-case
                            (open-existing)
                          (error (c)
                            (if (and recover-dirty dirty-cond-sym (typep c dirty-cond-sym)
                                     (probe-file dirty-file))
                                (progn
                                  (format *error-output*
                                          "WARNING: KB store ~a was not closed cleanly; removing stale ~a and running recovery.~%"
                                          db-dir dirty-file)
                                  (finish-output *error-output*)
                                  (delete-file dirty-file)
                                  (open-existing))
                                (error c))))
                        (apply make-fn graph-name db-dir :buffer-pool-size 500 peer-args))))
            (unless (eq graph-name :cl-ag-kb)
              (vg-adopt-kb-schema vg))
            vg))))))

(defun vg-close-store (graph)
  "Cleanly close VivaceGraph handle GRAPH if non-NIL, clearing image-level registries once no stores remain open."
  (when (and graph (find-package :graph-db))
    (let ((close-fn (find-symbol "CLOSE-GRAPH" :graph-db)))
      (ignore-errors (funcall close-fn graph)))
    (when (null (vg-open-graphs))
      (let ((sreg-sym (find-symbol "*STORE-REGISTRY*" :graph-db))
            (treg-sym (find-symbol "*TYPE-REGISTRY*" :graph-db)))
        (when (and sreg-sym (boundp sreg-sym)) (setf (symbol-value sreg-sym) nil))
        (when (and treg-sym (boundp treg-sym)) (setf (symbol-value treg-sym) nil))))))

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

(defun vg-call-with-tx (vg thunk)
  "Run THUNK inside a VivaceGraph transaction on VG without runtime EVAL."
  (let ((tx-mgr (funcall (find-symbol "TRANSACTION-MANAGER" :graph-db) vg))
        (cwt (find-symbol "CALL-WITH-TRANSACTION" :graph-db))
        (graph-sym (find-symbol "*GRAPH*" :graph-db)))
    (progv (list graph-sym) (list vg)
      (funcall cwt thunk tx-mgr))))

(defun vg-mirror-claim (graph claim)
  "Mirror accepted CLAIM plist into VivaceGraph store GRAPH as a spacetime claim vertex."
  (when (and graph (find-package :graph-db) (find-package :graph-db.spacetime))
    (let* ((ctor (find-symbol "MAKE-KB-CLAIM-BINARY" :cl-ag))
           (pred (iri->vg-relation (getf claim :predicate)))
           (subj (getf claim :subject))
           (obj (let ((o (getf claim :object)))
                  (if (stringp o) o (princ-to-string o))))
           (producer (vg-sanitize-producer (or (getf claim :actor) (getf claim :source) "kb"))))
      (when (and ctor (fboundp ctor))
        (handler-case
            (vg-call-with-tx
             graph
             (lambda ()
               (funcall ctor :graph graph
                        :subject-namespace :entity
                        :subject-key subj
                        :relation pred
                        :object-namespace :value
                        :object-key obj
                        :producer producer
                        :standing :observed)))
          (error () nil))))))

;;; ----------------------------------------------------------------------------
;;; Service state & 100% VivaceGraph-native durable storage
;;; ----------------------------------------------------------------------------

(defstruct (service (:conc-name service-))
  "Single local owner of one durable VivaceGraph knowledge store per authorized data domain."
  (domain "default" :type string)
  (store-dir "" :type string)
  (lock (bt:make-lock "cl-ag-kb-service"))
  (vg-graph nil)
  (peer-role nil)
  (origin-id nil)
  (origin-tag "local" :type string)
  (peer-host nil)
  (replication-port nil)
  (replication-key nil)
  (seq 0 :type integer)
  (min-seq 0 :type integer)
  (max-history 10000 :type integer)
  (events nil :type list)
  (claims (make-hash-table :test #'equal))
  (claim-order nil :type list)
  (dedup (make-hash-table :test #'equal)) ; "actor|req-id" -> (:digest D :reply SEXP-PLIST)
  (proposals (make-hash-table :test #'equal))
  (disputes (make-hash-table :test #'equal))
  (attempts (make-hash-table :test #'equal))
  (work-owners (make-hash-table :test #'equal))
  (pending-digests (make-hash-table :test #'equal))
  (run-budgets (make-hash-table :test #'equal))
  (plans (make-hash-table :test #'equal))
  (vg-records (make-hash-table :test #'equal)) ; (kind . key) -> (vertex-id . payload-sexp)
  (vg-seen-tx-id 0 :type integer)
  (lock-fd nil)
  (socket-path nil)
  (listener nil)
  (server-thread nil)
  (running-p nil :type boolean)
  (closed-p nil :type boolean))

(defun vg-highest-tx-id (vg)
  "Return a monotonic VivaceGraph watermark combining committed local tx-id and device pull-cursor."
  (if (and vg (find-package :graph-db))
      (let ((tx-fn (find-symbol "LOAD-HIGHEST-TRANSACTION-ID" :graph-db))
            (pull-fn (find-symbol "LOAD-PEER-PULL-CURSOR" :graph-db)))
        (+ (or (and tx-fn (fboundp tx-fn) (ignore-errors (funcall tx-fn vg))) 0)
           (or (and pull-fn (fboundp pull-fn) (ignore-errors (funcall pull-fn vg))) 0)))
      0))

(defun maybe-refresh-from-vg-unlocked (kb)
  "If a background replication thread committed new VivaceGraph transactions, reload in-memory caches."
  (let* ((vg (service-vg-graph kb))
         (cur (vg-highest-tx-id vg)))
    (when (and vg (> cur (service-vg-seen-tx-id kb)))
      (load-state-unlocked kb)
      (setf (service-vg-seen-tx-id kb) (vg-highest-tx-id vg))
      t)))

(defun maybe-refresh-from-vg (kb)
  (when (member (service-peer-role kb) '(:hub :device))
    (bt:with-lock-held ((service-lock kb))
      (maybe-refresh-from-vg-unlocked kb))))

(defun default-socket-path (store-dir)
  (format nil "~a/kb.sock" (string-right-trim "/" store-dir)))

(defun vg-backup-path (backup-dir)
  (format nil "~a/vg-snapshot.sexp" (string-right-trim "/" backup-dir)))

(defun serialize-record-sexp (form)
  (with-standard-io-syntax
    (let ((*print-pretty* nil)
          (*print-readably* nil)
          (*package* (find-package :cl-ag-kb)))
      (prin1-to-string form))))

(defun deserialize-record-sexp (str)
  (with-standard-io-syntax
    (let ((*read-eval* nil)
          (*package* (find-package :cl-ag-kb)))
      (read-from-string str))))

(defun event-record-key (ev origin-tag)
  (format nil "~a-~12,'0d" (or (getf ev :origin-tag) origin-tag "local") (or (getf ev :seq) 0)))

(defun collect-desired-records-unlocked (kb)
  "Build hash table mapping (KIND . KEY) -> (SEQ . PAYLOAD-SEXP) for every KB metadata item."
  (let ((desired (make-hash-table :test #'equal))
        (tag (service-origin-tag kb)))
    (flet ((put (kind key seq val)
             (setf (gethash (cons kind key) desired)
                   (cons (or seq 0) (serialize-record-sexp val)))))
      (put :meta (format nil "meta-~a" tag) (service-seq kb)
           (list :domain (service-domain kb)
                 :seq (service-seq kb)
                 :min-seq (service-min-seq kb)
                 :max-history (service-max-history kb)
                 :origin-tag tag))
      (dolist (ev (service-events kb))
        (put :event (event-record-key ev tag) (or (getf ev :seq) 0) ev))
      (maphash (lambda (k v) (put :claim k (or (getf v :seq) 0) v)) (service-claims kb))
      (maphash (lambda (k v) (put :dedup k (service-seq kb) v)) (service-dedup kb))
      (maphash (lambda (k v) (put :proposal k (or (getf v :seq) 0) v)) (service-proposals kb))
      (maphash (lambda (k v) (put :dispute k (service-seq kb) v)) (service-disputes kb))
      (maphash (lambda (k v) (put :attempt k (or (getf v :version) 0) v)) (service-attempts kb))
      (maphash (lambda (k v) (put :work-owner k (service-seq kb) v)) (service-work-owners kb))
      (maphash (lambda (k v) (put :pending-digest k (service-seq kb) v)) (service-pending-digests kb))
      (maphash (lambda (k v) (put :run-budget k (service-seq kb) v)) (service-run-budgets kb))
      (maphash (lambda (k v) (put :plan k (service-seq kb) v)) (service-plans kb)))
    desired))

(defun persist-state-unlocked (kb)
  "Atomically persist all changed KB metadata records as native VivaceGraph KB-RECORD vertices."
  (let ((vg (service-vg-graph kb)))
    (when (and vg (find-package :graph-db))
      (let* ((desired (collect-desired-records-unlocked kb))
             (tracked (service-vg-records kb))
             (to-create nil)
             (to-update nil)
             (to-delete nil))
        (maphash (lambda (ck entry)
                   (let ((cur (gethash ck tracked)))
                     (cond
                       ((null cur) (push (list ck (car entry) (cdr entry)) to-create))
                       ((not (string= (cdr cur) (cdr entry)))
                        (push (list ck (car cur) (car entry) (cdr entry)) to-update)))))
                 desired)
        (let ((own-meta-key (format nil "meta-~a" (service-origin-tag kb))))
          (maphash (lambda (ck cur)
                     (unless (or (gethash ck desired)
                                 (and (eq (car ck) :meta)
                                      (not (string= (cdr ck) own-meta-key))))
                       (push (list ck (car cur)) to-delete)))
                   tracked))
        (when (or to-create to-update to-delete)
          (let* ((ctor (find-symbol "MAKE-KB-RECORD" :cl-ag))
                 (lookup-fn (find-symbol "LOOKUP-VERTEX" :graph-db))
                 (copy-fn (find-symbol "COPY" :graph-db))
                 (save-fn (find-symbol "SAVE" :graph-db))
                 (delete-fn (find-symbol "DELETE-VERTEX" :graph-db))
                 (id-fn (find-symbol "ID" :graph-db))
                 (s-kind (intern "RECORD-KIND" :cl-ag))
                 (s-key (intern "RECORD-KEY" :cl-ag))
                 (s-payload (intern "PAYLOAD-SEXP" :cl-ag))
                 (s-seq (intern "RECORD-SEQ" :cl-ag)))
            (vg-call-with-tx
             vg
             (lambda ()
               (dolist (item to-create)
                 (destructuring-bind (ck seq payload) item
                   (let ((v (funcall ctor :graph vg
                                     :record-kind (car ck)
                                     :record-key (cdr ck)
                                     :payload-sexp payload
                                     :record-seq seq)))
                     (setf (gethash ck tracked) (cons (funcall id-fn v) payload)))))
               (dolist (item to-update)
                 (destructuring-bind (ck vid seq payload) item
                   (let* ((deleted-fn (find-symbol "DELETED-P" :graph-db))
                          (raw-v (funcall lookup-fn vid :graph vg))
                          (v (and raw-v
                                  (not (and deleted-fn (fboundp deleted-fn)
                                            (funcall deleted-fn raw-v)))
                                  raw-v)))
                     (if v
                         (let ((nv (funcall copy-fn v)))
                           (setf (slot-value nv s-kind) (car ck)
                                 (slot-value nv s-key) (cdr ck)
                                 (slot-value nv s-payload) payload
                                 (slot-value nv s-seq) seq)
                           (funcall save-fn nv :graph vg)
                           (setf (gethash ck tracked) (cons vid payload)))
                         (let ((nv (funcall ctor :graph vg
                                            :record-kind (car ck)
                                            :record-key (cdr ck)
                                            :payload-sexp payload
                                            :record-seq seq)))
                           (setf (gethash ck tracked) (cons (funcall id-fn nv) payload)))))))
               (dolist (item to-delete)
                 (destructuring-bind (ck vid) item
                   (let ((v (funcall lookup-fn vid :graph vg)))
                     (when v (funcall delete-fn v :graph vg)))
                   (remhash ck tracked))))))))
      (setf (service-vg-seen-tx-id kb) (vg-highest-tx-id vg))))
  t)

(defun prune-stale-disputes-unlocked (kb)
  "Remove any dispute witness in KB whose participating claims are missing or retracted.
Returns the number of pruned disputes."
  (let ((stale nil))
    (maphash (lambda (did w)
               (let ((cids (getf w :claims)))
                 (when (or (null cids)
                           (some (lambda (cid)
                                   (let ((c (gethash cid (service-claims kb))))
                                     (or (null c) (getf c :retracted-p))))
                                 cids))
                   (push did stale))))
             (service-disputes kb))
    (dolist (did stale)
      (remhash did (service-disputes kb)))
    (length stale)))

(defun reconcile-disputes-unlocked (kb)
  "Prune stale disputes for retracted claims and ensure any incompatible active earl:outcome pair
has a dispute witness. Returns total count of added + pruned disputes."
  (let ((removed (prune-stale-disputes-unlocked kb))
        (active nil)
        (added 0))
    (maphash (lambda (id claim)
               (declare (ignore id))
               (when (and (not (getf claim :retracted-p))
                          (string= (or (getf claim :domain) "default") (service-domain kb)))
                 (push claim active)))
             (service-claims kb))
    (loop for tail on active
          for a = (car tail)
          do (dolist (b (cdr tail))
               (let ((w (cl-ag:detect-outcome-dispute a b)))
                 (when (and w (null (gethash (getf w :id) (service-disputes kb))))
                   (setf (getf w :domain) (service-domain kb)
                         (getf w :project) (or (getf a :project) (getf b :project) "default")
                         (getf w :visibility) (or (getf a :visibility) :project)
                         (getf w :provider-disclosable)
                         (and (getf a :provider-disclosable) (getf b :provider-disclosable)))
                   (setf (gethash (getf w :id) (service-disputes kb)) w)
                   (incf added)))))
    (+ added removed)))

(defun load-state-unlocked (kb)
  "Rebuild ALL in-memory KB indexes directly from VivaceGraph KB-RECORD vertices."
  (let ((vg (service-vg-graph kb)))
    (clrhash (service-claims kb))
    (clrhash (service-dedup kb))
    (clrhash (service-proposals kb))
    (clrhash (service-disputes kb))
    (clrhash (service-attempts kb))
    (clrhash (service-work-owners kb))
    (clrhash (service-pending-digests kb))
    (clrhash (service-run-budgets kb))
    (clrhash (service-plans kb))
    (clrhash (service-vg-records kb))
    (setf (service-events kb) nil
          (service-claim-order kb) nil)
    (when (and vg (find-package :graph-db))
      (let* ((map-fn (find-symbol "MAP-VERTICES" :graph-db))
             (id-fn (find-symbol "ID" :graph-db))
             (rec-class (intern "KB-RECORD" :cl-ag))
             (s-kind (intern "RECORD-KIND" :cl-ag))
             (s-key (intern "RECORD-KEY" :cl-ag))
             (s-payload (intern "PAYLOAD-SEXP" :cl-ag))
             (events nil)
             (claims-with-seq nil)
             (max-seq 0)
             (max-min-seq 0))
        (funcall map-fn
                 (lambda (v)
                   (when (typep v rec-class)
                     (let* ((kind (slot-value v s-kind))
                            (key (slot-value v s-key))
                            (payload-str (slot-value v s-payload))
                            (val (deserialize-record-sexp payload-str))
                            (ck (cons kind key)))
                       (setf (gethash ck (service-vg-records kb)) (cons (funcall id-fn v) payload-str))
                       (case kind
                         (:meta
                          (when (and (getf val :domain) (string= (service-domain kb) "default"))
                            (setf (service-domain kb) (getf val :domain)))
                          (setf max-seq (max max-seq (or (getf val :seq) 0))
                                max-min-seq (max max-min-seq (or (getf val :min-seq) 0)))
                          (when (getf val :max-history)
                            (setf (service-max-history kb) (getf val :max-history))))
                         (:event
                          (setf max-seq (max max-seq (or (getf val :seq) 0)))
                          (push val events))
                         (:claim
                          (setf max-seq (max max-seq (or (getf val :seq) 0)))
                          (setf (gethash key (service-claims kb)) val)
                          (push (cons (or (getf val :seq) 0) key) claims-with-seq))
                         (:dedup (setf (gethash key (service-dedup kb)) val))
                         (:proposal (setf (gethash key (service-proposals kb)) val))
                         (:dispute (setf (gethash key (service-disputes kb)) val))
                         (:attempt (setf (gethash key (service-attempts kb)) val))
                         (:work-owner (setf (gethash key (service-work-owners kb)) val))
                         (:pending-digest (setf (gethash key (service-pending-digests kb)) val))
                         (:run-budget (setf (gethash key (service-run-budgets kb)) val))
                         (:plan (setf (gethash key (service-plans kb)) val))))))
                 vg)
        (setf (service-seq kb) max-seq
              (service-min-seq kb) max-min-seq
              ;; Newest first (descending seq, tie-break by timestamp/op)
              (service-events kb)
              (sort events (lambda (a b)
                             (let ((sa (or (getf a :seq) 0))
                                   (sb (or (getf b :seq) 0)))
                               (if (/= sa sb) (> sa sb)
                                   (string> (or (getf a :at) "") (or (getf b :at) ""))))))
              (service-claim-order kb)
              (mapcar #'cdr (sort claims-with-seq
                                  (lambda (a b)
                                    (if (/= (car a) (car b))
                                        (> (car a) (car b))
                                        (string> (cdr a) (cdr b)))))))
        (when (plusp (reconcile-disputes-unlocked kb))
          (persist-state-unlocked kb))
        (setf (service-vg-seen-tx-id kb) (vg-highest-tx-id vg)))))
  t)

(defun refresh-from-vg (kb)
  "Reload in-memory KB caches from VivaceGraph (e.g. after peer-sync) and detect new disputes."
  (bt:with-lock-held ((service-lock kb))
    (load-state-unlocked kb)
    (list :seq (service-seq kb)
          :claims-count (hash-table-count (service-claims kb))
          :disputes-count (hash-table-count (service-disputes kb)))))

(defun register-peer (kb peer-name-or-id &key key)
  "Authorize a remote peer device on a :HUB KB service."
  (bt:with-lock-held ((service-lock kb))
    (let* ((vg (service-vg-graph kb))
           (reg-fn (find-symbol "REGISTER-PEER-DEVICE" :graph-db))
           (oid (if (stringp peer-name-or-id)
                    (make-peer-origin-id peer-name-or-id)
                    peer-name-or-id)))
      (unless (and vg (eq (service-peer-role kb) :hub) reg-fn (fboundp reg-fn))
        (cl-ag::contract-fail :invalid "register-peer requires a :hub peer-replication KB service."))
      (if key
          (funcall reg-fn vg :origin-id oid :key key)
          (funcall reg-fn vg :origin-id oid)))))

(defun start-peer-replication (kb &key peers)
  "Ensure peer replication is active on KB (registering any PEERS on a :hub)."
  (dolist (p peers)
    (register-peer kb p))
  (bt:with-lock-held ((service-lock kb))
    (let ((vg (service-vg-graph kb)))
      (when (and vg (service-peer-role kb))
        (let ((port-fn (find-symbol "REPLICATION-PORT" :graph-db)))
          (when (and port-fn (fboundp port-fn))
            (setf (service-replication-port kb) (funcall port-fn vg))))
        t))))

(defun stop-peer-replication (kb)
  "Stop peer replication threads on KB if running."
  (bt:with-lock-held ((service-lock kb))
    (let ((vg (service-vg-graph kb))
          (stop-fn (find-symbol "STOP-REPLICATION" :graph-db)))
      (when (and vg (service-peer-role kb) stop-fn (fboundp stop-fn))
        (ignore-errors (funcall stop-fn vg)))))
  t)

(defun sync-with-hub (kb &key full-resync (attempts 10))
  "Bidirectionally push & pull VivaceGraph vertices with the configured hub, then refresh caches.
Always refreshes in-memory caches via UNWIND-PROTECT so any pulled vertices become visible even if
the subsequent push phase fails."
  (let ((vg (bt:with-lock-held ((service-lock kb))
              (unless (eq (service-peer-role kb) :device)
                (cl-ag::contract-fail :invalid "sync-with-hub requires a :device KB service."))
              (service-vg-graph kb)))
        (sync-fn (find-symbol "PEER-SYNC" :graph-db)))
    (unless (and vg sync-fn (fboundp sync-fn))
      (cl-ag::contract-fail :unavailable "VivaceGraph peer-sync is unavailable."))
    (let ((res nil)
          (completed-p nil))
      (unwind-protect
           (progn
             (setf res (funcall sync-fn vg :attempts attempts :full-resync full-resync)
                   completed-p t)
             (let ((refreshed (refresh-from-vg kb)))
               (append (list :synced t :peer-result (princ-to-string res)) refreshed)))
        (unless completed-p
          (ignore-errors (refresh-from-vg kb)))))))

(defun take-kb-lock (store-dir)
  "Acquire an exclusive non-blocking fcntl flock on STORE-DIR/kb.lock and return its fd."
  (let* ((dir (string-right-trim "/" (namestring store-dir)))
         (path (format nil "~a/kb.lock" dir))
         (fd (posix:open path (logior posix:o-rdwr posix:o-creat) #o600)))
    (handler-case
        (progn
          (posix:fcntl fd posix:f-setlk
                       (make-instance 'posix:flock :type posix:f-wrlck :whence posix:seek-set
                                                   :start 0 :len 0))
          fd)
      (posix:syscall-error ()
        (ignore-errors (posix:close fd))
        (cl-ag::contract-fail :conflict "KB store at ~a is already locked by a live process." dir)))))

(defun release-kb-lock (kb)
  "Release KB's exclusive store lock fd if held."
  (let ((fd (service-lock-fd kb)))
    (when fd
      (setf (service-lock-fd kb) nil)
      (ignore-errors (posix:close fd)))))

(defun open-service (store-dir &key (domain "default") (max-history 10000) (use-vg t)
                                    peer-role origin-id origin-name peer-host
                                    replication-port replication-key peers)
  "Open or create a 100% VivaceGraph-backed KB SERVICE owning STORE-DIR for DOMAIN.
All claims, events, dedup records, proposals, disputes, attempts, budgets, and plans
are stored natively as VivaceGraph vertices (no state.sexp). Optional PEER-ROLE
(:HUB or :DEVICE) enables VivaceGraph 5.1.0 native TCP peer-streaming replication."
  (declare (ignore use-vg))
  (when peer-role
    (unless (member peer-role '(:hub :device))
      (cl-ag::contract-fail :invalid "peer-role must be :hub or :device, got ~s." peer-role))
    (unless (and (integerp replication-port) (<= 0 replication-port 65535))
      (cl-ag::contract-fail :invalid "open-service with :peer-role ~s requires integer :replication-port (0..65535)." peer-role))
    (unless (and (stringp replication-key) (plusp (length replication-key)))
      (cl-ag::contract-fail :invalid "open-service with :peer-role ~s requires non-empty :replication-key." peer-role))
    (when (and (eq peer-role :device)
               (not (and (stringp peer-host) (plusp (length peer-host)))))
      (cl-ag::contract-fail :invalid "open-service with :peer-role :device requires non-empty :peer-host.")))
  (let* ((dir (string-right-trim "/" (namestring store-dir)))
         (oid (or origin-id (make-peer-origin-id (or origin-name (default-host-origin-name))))))
    (ensure-directories-exist (format nil "~a/.keep" dir))
    (let* ((lock-fd (take-kb-lock dir))
           (kb (make-service :domain domain
                             :store-dir dir
                             :lock-fd lock-fd
                             :peer-role peer-role
                             :origin-id oid
                             :origin-tag (peer-origin-tag oid)
                             :peer-host peer-host
                             :replication-port replication-port
                             :replication-key replication-key
                             :max-history max-history))
           (ok nil))
      (unwind-protect
           (progn
             (bt:with-lock-held ((service-lock kb))
               (setf (service-vg-graph kb)
                     (vg-open-store dir
                                    :peer-role peer-role
                                    :origin-id oid
                                    :peer-host peer-host
                                    :replication-port replication-port
                                    :replication-key replication-key
                                    :recover-dirty t))
               (load-state-unlocked kb)
               (when (zerop (hash-table-count (service-vg-records kb)))
                 (persist-state-unlocked kb)))
             (when (and (eq peer-role :hub) peers)
               (dolist (p peers) (register-peer kb p)))
             (setf ok t)
             kb)
        (unless ok
          (ignore-errors (stop-peer-replication kb))
          (ignore-errors (vg-close-store (service-vg-graph kb)))
          (setf (service-vg-graph kb) nil)
          (release-kb-lock kb))))))

(defun close-service (kb)
  "Cleanly shut down KB's socket listener and peer replication (if running), persist state, and close VivaceGraph."
  (when kb
    (setf (service-running-p kb) nil)
    (when (service-listener kb)
      (ignore-errors (sb-bsd-sockets:socket-shutdown (service-listener kb) :direction :io))
      (ignore-errors (sb-bsd-sockets:socket-close (service-listener kb)))
      (setf (service-listener kb) nil))
    (when (and (service-socket-path kb) (probe-file (service-socket-path kb)))
      (ignore-errors (delete-file (service-socket-path kb))))
    (ignore-errors (stop-peer-replication kb))
    (bt:with-lock-held ((service-lock kb))
      (unless (service-closed-p kb)
        (ignore-errors (persist-state-unlocked kb))
        (vg-close-store (service-vg-graph kb))
        (setf (service-vg-graph kb) nil
              (service-closed-p kb) t))
      (release-kb-lock kb)))
  t)

(defun backup (kb backup-dir)
  "Create a consistent native VivaceGraph snapshot backup of KB into BACKUP-DIR."
  (let* ((dest (string-right-trim "/" (namestring backup-dir)))
         (snap (vg-backup-path dest)))
    (ensure-directories-exist (format nil "~a/.keep" dest))
    (when (probe-file snap) (delete-file snap))
    (bt:with-lock-held ((service-lock kb))
      (persist-state-unlocked kb)
      (let ((vg (service-vg-graph kb))
            (backup-fn (find-symbol "BACKUP" :graph-db)))
        (unless (and vg backup-fn (fboundp backup-fn))
          (cl-ag::contract-fail :unavailable "VivaceGraph backup is unavailable."))
        (funcall backup-fn vg snap)))
    dest))

(defun restore (backup-dir target-dir &key (domain "default") (use-vg t))
  "Restore a VivaceGraph KB backup from BACKUP-DIR into fresh TARGET-DIR and return an opened KB SERVICE."
  (declare (ignore use-vg))
  (let* ((src (vg-backup-path (string-right-trim "/" (namestring backup-dir))))
         (dst-dir (string-right-trim "/" (namestring target-dir)))
         (recreate-fn (find-symbol "RECREATE-GRAPH" :graph-db)))
    (unless (probe-file src)
      (cl-ag::contract-fail :unavailable "KB VivaceGraph backup snapshot missing at ~a." src))
    (let ((kb (open-service dst-dir :domain domain)))
      (bt:with-lock-held ((service-lock kb))
        ;; Clear bootstrap meta record before replaying exact snapshot
        (let ((vg (service-vg-graph kb))
              (delete-fn (find-symbol "DELETE-VERTEX" :graph-db))
              (map-fn (find-symbol "MAP-VERTICES" :graph-db)))
          (let ((existing nil))
            (funcall map-fn (lambda (v) (push v existing)) vg)
            (when existing
              (vg-call-with-tx vg (lambda ()
                                    (dolist (v existing)
                                      (funcall delete-fn v :graph vg))))))
          (funcall recreate-fn vg src :package-name :cl-ag)
          (load-state-unlocked kb)))
      kb)))

(defun migrate-legacy-state-sexp (kb legacy-store-dir &key (provider-disclosable t))
  "One-time migration: ingest all active claims from a legacy STATE.SEXP store into VG-native KB."
  (let* ((dir (string-right-trim "/" (namestring legacy-store-dir)))
         (path (format nil "~a/state.sexp" dir)))
    (unless (probe-file path)
      (cl-ag::contract-fail :unavailable "Legacy state.sexp not found at ~a." path))
    (let* ((data (with-open-file (in path :direction :input :external-format :utf-8)
                   (let ((*read-eval* nil))
                     (read in))))
           (claims (getf data :claims))
           (imported 0)
           (skipped 0))
      (dolist (pair claims)
        (let ((c (cdr pair)))
          (if (getf c :retracted-p)
              (incf skipped)
              (let* ((project (or (getf c :project) "default"))
                     (domain (or (getf c :domain) (service-domain kb)))
                     (ctx (make-client-context
                           :actor (or (getf c :actor) "migration")
                           :project project
                           :domain domain
                           :allowed-projects (list :all)
                           :visibility (or (getf c :visibility) :project)
                           :provider-disclosable provider-disclosable
                           :origin (or (getf c :origin) "legacy-migration")))
                     (subj (getf c :subject))
                     (pred (getf c :predicate))
                     (obj (or (getf c :object-term) (getf c :object)))
                     (source (or (getf c :source) "legacy"))
                     (rev (or (getf c :revision) "legacy"))
                     (env (or (getf c :environment) "host"))
                     (req (format nil "mig-~a"
                                  (subseq (cl-ag::sha256-hex
                                           (format nil "~a|~a|~a|~s|~a"
                                                   project subj pred obj rev))
                                          0 24)))
                     (rep (observe kb ctx
                                   :request req
                                   :attempt (or (getf c :attempt) "migration")
                                   :subject subj
                                   :predicate pred
                                   :object obj
                                   :source source
                                   :revision rev
                                   :environment env
                                   :at (or (getf c :at) (cl-ag::iso-timestamp)))))
                (if (getf rep :error)
                    (incf skipped)
                    (incf imported))))))
      (list :imported imported :skipped skipped :total-source (length claims)))))

;;; ----------------------------------------------------------------------------
;;; Visibility & disclosure rules
;;; ----------------------------------------------------------------------------

(defun make-client-context (&key (actor "local-user") (project "default") (domain "default")
                                 allowed-projects (visibility :project)
                                 (provider-disclosable t) (for-provider nil)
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
  "Return T when ITEM is visible under connection context CTX.
Enforces domain, project/visibility scope, AND provider-disclosure boundary."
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
                         (member :all allowed)
                         (member item-project allowed :test #'string=)))
           (:private (and (equal (getf item :actor) (getf ctx :actor))
                          (or (null item-project)
                              (member item-project allowed :test #'string=))))
           (otherwise nil)))))

;;; ----------------------------------------------------------------------------
;;; Pure S-expression reply builders, monotonic events & deduplication
;;; ----------------------------------------------------------------------------

(defun ok-reply (request-id revision data)
  (list :v 1 :request (or request-id "") :revision revision :data data))

(defun error-reply (request-id code message)
  (let ((code-kw (if (keywordp code) code
                     (or (cl-ag::lookup-wire-keyword (princ-to-string code)) :invalid))))
    (list :v 1 :request (or request-id "")
          :error (list :code code-kw :message (princ-to-string message)))))

(defun append-event-unlocked (kb op ctx payload)
  "Allocate the next strictly monotonic sequence number and record an immutable event."
  (let* ((next-seq (incf (service-seq kb)))
         (ev (list :seq next-seq
                   :origin-tag (service-origin-tag kb)
                   :op op
                   :at (cl-ag::iso-timestamp)
                   :domain (service-domain kb)
                   :project (getf ctx :project)
                   :actor (getf ctx :actor)
                   :visibility (or (getf ctx :visibility) :project)
                   :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                   :payload payload)))
    (push ev (service-events kb))
    (when (> (length (service-events kb)) (service-max-history kb))
      (let* ((kept (subseq (service-events kb) 0 (service-max-history kb)))
             (oldest (car (last kept))))
        (setf (service-events kb) kept
              (service-min-seq kb) (max (service-min-seq kb) (1- (getf oldest :seq))))))
    ev))

(defun expire-history-before (kb seq-threshold)
  "Compact/expire change history with seq <= SEQ-THRESHOLD."
  (bt:with-lock-held ((service-lock kb))
    (setf (service-events kb)
          (remove-if (lambda (ev) (<= (getf ev :seq) seq-threshold)) (service-events kb))
          (service-min-seq kb) (max (service-min-seq kb) seq-threshold))
    (persist-state-unlocked kb)
    (service-min-seq kb)))

(defun dedup-key (ctx request-id)
  (format nil "~a|~a" (or (getf ctx :actor) "anon") request-id))

(defun check-dedup-unlocked (kb ctx request-id digest)
  "Check actor+request deduplication table storing pure S-expression replies."
  (if (and (stringp request-id) (plusp (length request-id)))
      (let ((entry (gethash (dedup-key ctx request-id) (service-dedup kb))))
        (cond
          ((null entry) (values :new nil))
          ((string= (getf entry :digest) digest)
           (let ((rep (getf entry :reply)))
             (values :replay (if (stringp rep)
                                 (cl-ag:parse-bounded-sexp rep)
                                 (copy-tree rep)))))
          (t (values :conflict nil))))
      (values :new nil)))

(defun store-dedup-unlocked (kb ctx request-id digest reply-sexp)
  "Atomically store S-expression deduplication record alongside the committed mutation."
  (when (and (stringp request-id) (plusp (length request-id)))
    (setf (gethash (dedup-key ctx request-id) (service-dedup kb))
          (list :digest digest :reply (copy-tree reply-sexp)))))

(defun claim->sexp (claim &key (compact t))
  "Serialize internal claim plist into a pure S-expression plist."
  (list :id (getf claim :id)
        :claim-key (or (getf claim :claim-key) "")
        :subject (if compact (cl-ag:compact-term (getf claim :subject)) (getf claim :subject))
        :predicate (if compact (cl-ag:compact-term (getf claim :predicate)) (getf claim :predicate))
        :object (let ((o (getf claim :object)))
                  (cond ((cl-ag:typed-literal-p o) (cl-ag::serialize-rdf-term-sexp o :compact compact))
                        ((stringp o) (if compact (cl-ag:compact-term o) o))
                        (t (princ-to-string o))))
        :source (or (getf claim :source) "")
        :revision (or (getf claim :revision) "")
        :environment (or (getf claim :environment) "")
        :attempt (or (getf claim :attempt) "")
        :project (or (getf claim :project) "")
        :standing (or (getf claim :standing) :observed)
        :current (not (getf claim :retracted-p))
        :rule-id (or (getf claim :rule-id) "")
        :rule-version (or (getf claim :rule-version) 0)
        :premises (copy-list (getf claim :premises))
        :recorded-at (or (getf claim :recorded-at) "")
        :valid-at (or (getf claim :at) "")
        :seq (or (getf claim :seq) 0)))

(defun dispute->sexp (w)
  (list :id (getf w :id)
        :reason (getf w :reason)
        :claims (copy-list (getf w :claims))
        :subject (or (getf w :subject) "")
        :predicate (cl-ag:compact-term (or (getf w :predicate) "earl:outcome"))
        :revision (or (getf w :revision) "")
        :environment (or (getf w :environment) "")))

;;; ----------------------------------------------------------------------------
;;; Core KB operations (pure Lisp / S-expression API — ZERO JSON!)
;;; ----------------------------------------------------------------------------

(defun observe (kb ctx &key request attempt subject predicate object source revision environment
                            (at (cl-ag::iso-timestamp)) extra-fields)
  "Validate, deduplicate, and atomically store an observation claim in KB."
  (let* ((req-id (or request (format nil "obs-~d-~d" (get-universal-time) (random 1000000))))
         (data (append (list :attempt (or attempt "direct")
                             :subject subject
                             :predicate predicate
                             :object object
                             :source source
                             :revision revision
                             :environment environment
                             :at at)
                       extra-fields))
         (obs (cl-ag::validate-observation-sexp
               (list :v 1 :op :observe :request req-id :data data)
               :project (getf ctx :project)))
         (digest (getf obs :digest)))
    (bt:with-lock-held ((service-lock kb))
      (multiple-value-bind (status cached) (check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from observe cached))
        (when (eq status :conflict)
          (return-from observe
            (error-reply req-id :conflict "Request ID reused with different payload."))))
      (let* ((claim-id (format nil "c-~a-~d"
                               (service-origin-tag kb)
                               (1+ (service-seq kb))))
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
                          :recorded-at (cl-ag::iso-timestamp)
                          :actor (getf ctx :actor)
                          :project (getf ctx :project)
                          :domain (service-domain kb)
                          :origin (getf ctx :origin)
                          :visibility (or (getf ctx :visibility) :project)
                          :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                          :standing :observed
                          :retracted-p nil
                          :premises nil
                          :rule-id nil
                          :rule-version nil))
             (new-disputes nil))
        (maphash (lambda (other-id other)
                   (declare (ignore other-id))
                   (when (and (not (getf other :retracted-p))
                              (string= (or (getf other :domain) "default") (service-domain kb)))
                     (let ((w (cl-ag:detect-outcome-dispute claim other)))
                       (when w
                         (setf (getf w :domain) (service-domain kb)
                               (getf w :project) (getf ctx :project)
                               (getf w :visibility) (or (getf ctx :visibility) :project)
                               (getf w :provider-disclosable)
                               (and (getf claim :provider-disclosable)
                                    (getf other :provider-disclosable)))
                         (setf (gethash (getf w :id) (service-disputes kb)) w)
                         (push (getf w :id) new-disputes)))))
                 (service-claims kb))
        (let* ((ev (append-event-unlocked kb :observe ctx (list :claim claim-id :disputes new-disputes)))
               (seq (getf ev :seq)))
          (setf (getf claim :seq) seq
                (gethash claim-id (service-claims kb)) claim)
          (push claim-id (service-claim-order kb))
          (vg-mirror-claim (service-vg-graph kb) claim)
          (let ((reply (ok-reply req-id seq (list :claim claim-id :disputes (nreverse new-disputes)))))
            (store-dedup-unlocked kb ctx req-id digest reply)
            (persist-state-unlocked kb)
            reply))))))

(defun retract (kb ctx &key request claim (reason "retracted"))
  "Retract CLAIM by ID, recording an event on the monotonic sequence cursor."
  (let* ((req-id (or request (format nil "ret-~a-~d" claim (get-universal-time))))
         (data (list :claim claim :reason reason))
         (digest (cl-ag:canonical-sexp-digest data)))
    (unless (and (stringp claim) (plusp (length claim)))
      (return-from retract (error-reply req-id :invalid "retract requires :claim.")))
    (bt:with-lock-held ((service-lock kb))
      (multiple-value-bind (status cached) (check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from retract cached))
        (when (eq status :conflict)
          (return-from retract (error-reply req-id :conflict "Request ID reused with different payload."))))
      (let ((c (gethash claim (service-claims kb))))
        (unless (and c (item-visible-p c ctx))
          (return-from retract (error-reply req-id :invalid "Unknown or inaccessible claim.")))
        (setf (getf c :retracted-p) t
              (getf c :retracted-at) (cl-ag::iso-timestamp)
              (getf c :retract-reason) reason)
        (prune-stale-disputes-unlocked kb)
        (let* ((ev (append-event-unlocked kb :retract ctx (list :claim claim :reason reason)))
               (reply (ok-reply req-id (getf ev :seq) (list :claim claim :retracted t))))
          (store-dedup-unlocked kb ctx req-id digest reply)
          (persist-state-unlocked kb)
          reply)))))

(defun validate-backup-dir (dir)
  "Ensure DIR is a safe absolute path without parent traversal under HOME, XDG_STATE_HOME, or /tmp."
  (unless (and (stringp dir) (plusp (length dir)) (char= (char dir 0) #\/))
    (cl-ag::contract-fail :invalid "backup-dir must be an absolute path."))
  (when (search "/.." dir)
    (cl-ag::contract-fail :invalid "backup-dir must not contain parent traversal."))
  (let* ((trimmed (string-right-trim "/" dir))
         (home (string-right-trim "/" (or (posix:getenv "HOME") "")))
         (state (string-right-trim "/" (or (posix:getenv "XDG_STATE_HOME") "")))
         (allowed (remove-if (lambda (p) (zerop (length p)))
                             (list home state "/tmp"))))
    (unless (some (lambda (prefix)
                    (or (string= trimmed prefix)
                        (uiop:string-prefix-p (concatenate 'string prefix "/") trimmed)))
                  allowed)
      (cl-ag::contract-fail :invalid "backup-dir must reside under HOME, XDG_STATE_HOME, or /tmp."))
    trimmed))

(defun file-sha256-hex (path)
  "Return the lowercase SHA-256 hex digest and byte length of file at PATH."
  (let ((digest (crypto:make-digest :sha256))
        (buf (make-array 16384 :element-type '(unsigned-byte 8)))
        (total 0))
    (with-open-file (in path :direction :input :element-type '(unsigned-byte 8))
      (loop for n = (read-sequence buf in)
            while (plusp n)
            do (crypto:update-digest digest buf :end n)
               (incf total n)))
    (values (string-downcase (crypto:byte-array-to-hex-string (crypto:produce-digest digest)))
            total)))

(defun backup-snapshot-op (kb request-id backup-dir)
  "Create a consistent VivaceGraph snapshot in BACKUP-DIR and return an S-expression reply with digest and size."
  (let* ((dest (validate-backup-dir backup-dir))
         (snap (vg-backup-path dest)))
    (backup kb dest)
    (multiple-value-bind (sha bytes) (file-sha256-hex snap)
      (bt:with-lock-held ((service-lock kb))
        (ok-reply request-id (service-seq kb)
                  (list :backup-dir dest
                        :snapshot snap
                        :bytes bytes
                        :sha256 sha
                        :seq (service-seq kb)
                        :claims-count (hash-table-count (service-claims kb))))))))

(defun lookup (kb ctx &key request subject predicate object project revision environment
                           include-retracted for-provider (limit 50))
  "Bounded visibility-filtered claim lookup returning pure S-expression reply.
FOR-PROVIDER can only narrow visibility (never widen it)."
  (let* ((eff-ctx (if (and for-provider (not (getf ctx :for-provider)))
                      (let ((copy (copy-list ctx)))
                        (setf (getf copy :for-provider) t)
                        copy)
                      ctx))
         (pred (when (and (stringp predicate) (plusp (length predicate)))
                 (if (position #\: predicate) (cl-ag:expand-term predicate) predicate)))
         (obj (when (and (stringp object) (plusp (length object)))
                (if (position #\: object) (cl-ag:expand-term object) object)))
         (cap (min (max 1 (if (integerp limit) limit 50)) 500)))
    (bt:with-lock-held ((service-lock kb))
      (let ((matches nil)
            (truncated nil))
        (dolist (cid (service-claim-order kb))
          (let ((c (gethash cid (service-claims kb))))
            (when (and c
                       (item-visible-p c eff-ctx)
                       (or include-retracted (not (getf c :retracted-p)))
                       (or (null subject) (string= subject (getf c :subject))
                           (string= subject (cl-ag:compact-term (getf c :subject))))
                       (or (null pred) (string= pred (getf c :predicate)))
                       (or (null obj) (equal obj (getf c :object)))
                       (or (null project) (equal project (getf c :project)))
                       (or (null revision) (equal revision (getf c :revision)))
                       (or (null environment) (equal environment (getf c :environment))))
              (if (< (length matches) cap)
                  (push (claim->sexp c) matches)
                  (progn (setf truncated t) (return))))))
        (ok-reply request (service-seq kb)
                  (list :claims (nreverse matches) :truncated truncated))))))

(defun explain (kb ctx &key request claim expand)
  "Explain CLAIM (conclusion by default; premises, rule, and disputes when EXPAND is true)."
  (unless (and (stringp claim) (plusp (length claim)))
    (return-from explain (error-reply request :invalid "explain requires :claim.")))
  (bt:with-lock-held ((service-lock kb))
    (let ((c (gethash claim (service-claims kb))))
      (unless (and c (item-visible-p c ctx))
        (return-from explain (error-reply request :invalid "Unknown or inaccessible claim.")))
      (let ((disputes nil))
        (maphash (lambda (wid w)
                   (declare (ignore wid))
                   (when (and (member claim (getf w :claims) :test #'string=)
                              (item-visible-p w ctx))
                     (push (dispute->sexp w) disputes)))
                 (service-disputes kb))
        (let ((data (list :conclusion (claim->sexp c)
                          :expanded (not (null expand))
                          :disputed (not (null disputes)))))
          (when expand
            (let ((premises (loop for pid in (getf c :premises)
                                  for pc = (gethash pid (service-claims kb))
                                  when (and pc (item-visible-p pc ctx))
                                    collect (claim->sexp pc))))
              (setf data (append data
                                 (list :premises premises
                                       :disputes disputes
                                       :rule (list :id (or (getf c :rule-id) "")
                                                   :version (or (getf c :rule-version) 0)))))))
          (ok-reply request (service-seq kb) data))))))

(defun changes (kb ctx &key request (since 0) (limit 100) for-provider)
  "Paginate durable monotonic change events strictly after SINCE, signaling :CURSOR-EXPIRED with snapshot.
FOR-PROVIDER can only narrow visibility (never widen it)."
  (let ((eff-ctx (if (and for-provider (not (getf ctx :for-provider)))
                     (let ((copy (copy-list ctx)))
                       (setf (getf copy :for-provider) t)
                       copy)
                     ctx))
        (cap (min (max 1 (if (integerp limit) limit 100)) 500)))
    (unless (and (integerp since) (>= since 0))
      (return-from changes (error-reply request :invalid "changes :since must be a non-negative integer.")))
    (bt:with-lock-held ((service-lock kb))
      (when (< since (service-min-seq kb))
        (let ((snap-claims nil))
          (dolist (cid (reverse (service-claim-order kb)))
            (let ((c (gethash cid (service-claims kb))))
              (when (and c (not (getf c :retracted-p)) (item-visible-p c eff-ctx))
                (push (claim->sexp c) snap-claims))))
          (return-from changes
            (list :v 1
                  :request (or request "")
                  :revision (service-seq kb)
                  :error (list :code :cursor-expired
                               :message (format nil "Cursor ~d expired (min retained ~d); resynchronize from snapshot."
                                                since (service-min-seq kb)))
                  :data (list :snapshot-seq (service-seq kb)
                              :claims (nreverse snap-claims))))))
      (let* ((ordered (reverse (service-events kb)))
             (eligible (remove-if-not (lambda (ev)
                                        (and (> (getf ev :seq) since)
                                             (item-visible-p ev eff-ctx)))
                                      ordered))
             (page (if (> (length eligible) cap) (subseq eligible 0 cap) eligible))
             (has-more (> (length eligible) cap))
             (next-cursor (if page (getf (car (last page)) :seq) (max since (service-seq kb))))
             (rendered
               (loop for ev in page
                     collect (list :seq (getf ev :seq)
                                   :op (getf ev :op)
                                   :at (getf ev :at)
                                   :project (or (getf ev :project) "")
                                   :claim (or (getf (getf ev :payload) :claim) "")
                                   :attempt (or (getf (getf ev :payload) :attempt) "")
                                   :status (or (getf (getf ev :payload) :status) "")))))
        (ok-reply request (service-seq kb)
                  (list :events rendered
                        :next-cursor next-cursor
                        :has-more has-more
                        :latest-seq (service-seq kb)))))))

(defun propose (kb ctx &key request (kind :rule) payload scope (rationale ""))
  "Store a proposed rule, plan, hypothesis, axiom, or follow-up as a pure S-expression record."
  (let* ((req-id (or request (format nil "prop-~d-~d" (get-universal-time) (random 100000))))
         (kind-kw (if (keywordp kind) kind
                      (intern (string-upcase (princ-to-string kind)) :keyword)))
         (data (list :kind kind-kw :payload payload :scope (or scope (getf ctx :project)) :rationale rationale))
         (digest (cl-ag:canonical-sexp-digest data)))
    (unless (and payload (or (listp payload) (hash-table-p payload)))
      (return-from propose (error-reply req-id :invalid "propose requires :payload.")))
    (case kind-kw
      (:rule (cl-ag:validate-rule-fixture payload))
      (:plan (if (hash-table-p payload) (cl-ag:validate-plan payload) payload))
      ((:hypothesis :axiom :followup) nil)
      (otherwise (return-from propose
                   (error-reply req-id :unsupported (format nil "Unsupported proposal kind ~s." kind-kw)))))
    (bt:with-lock-held ((service-lock kb))
      (multiple-value-bind (status cached) (check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from propose cached))
        (when (eq status :conflict)
          (return-from propose (error-reply req-id :conflict "Request ID reused with different payload."))))
      (let* ((pid (format nil "prop-~d" (1+ (hash-table-count (service-proposals kb)))))
             (ev (append-event-unlocked kb :propose ctx (list :proposal pid :kind kind-kw)))
             (prop (list :id pid
                         :kind kind-kw
                         :payload payload
                         :scope (or scope (getf ctx :project))
                         :rationale rationale
                         :status :proposed
                         :actor (getf ctx :actor)
                         :project (getf ctx :project)
                         :domain (service-domain kb)
                         :visibility (or (getf ctx :visibility) :project)
                         :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                         :seq (getf ev :seq)
                         :at (getf ev :at))))
        (setf (gethash pid (service-proposals kb)) prop)
        (when (eq kind-kw :plan)
          (let ((plan-id (if (hash-table-p payload) (gethash "plan" payload) (getf payload :plan)))
                (ver (if (hash-table-p payload) (gethash "version" payload) (getf payload :version))))
            (when (and plan-id ver)
              (setf (gethash (format nil "~a@~d" plan-id ver) (service-plans kb)) prop))))
        (let ((reply (ok-reply req-id (getf ev :seq)
                               (list :proposal pid :kind kind-kw :status :proposed))))
          (store-dedup-unlocked kb ctx req-id digest reply)
          (persist-state-unlocked kb)
          reply)))))

(defun claim (kb ctx &key request work-id attempt (run "run-default") (exclusive t)
                          replicate (input-digest "") (check "") (role "investigator")
                          budget run-budget)
  "Atomically claim WORK-ID, create attempt version 1, and reserve durable run budget."
  (let* ((req-id (or request (format nil "claim-~a-~d" work-id (get-universal-time))))
         (att-id (or attempt (format nil "att-~d-~d" (get-universal-time) (random 100000))))
         (data (list :work-id work-id :attempt att-id :run run :exclusive (not (null exclusive))
                     :replicate (not (null replicate)) :input-digest (or input-digest "")
                     :check (or check "") :role role :budget budget :run-budget run-budget))
         (digest (cl-ag:canonical-sexp-digest data)))
    (unless (and (stringp work-id) (plusp (length work-id)))
      (return-from claim (error-reply req-id :invalid "claim requires :work-id.")))
    (bt:with-lock-held ((service-lock kb))
      (multiple-value-bind (status cached) (check-dedup-unlocked kb ctx req-id digest)
        (when (eq status :replay) (return-from claim cached))
        (when (eq status :conflict)
          (return-from claim (error-reply req-id :conflict "Request ID reused with different payload."))))
      (when (and exclusive (not replicate))
        (let* ((existing-aid (gethash work-id (service-work-owners kb)))
               (existing (and existing-aid (gethash existing-aid (service-attempts kb)))))
          (when (and existing (member (getf existing :status) '(:active :completed)))
            (return-from claim
              (error-reply req-id :conflict
                           (format nil "Work ~a already owned by attempt ~a (~a)."
                                   work-id existing-aid (getf existing :status)))))))
      (when (and (not replicate) (plusp (length input-digest)) (plusp (length check)))
        (let* ((dk (format nil "~a|~a" input-digest check))
               (pending-aid (gethash dk (service-pending-digests kb)))
               (pending (and pending-aid (gethash pending-aid (service-attempts kb)))))
          (when (and pending (eq (getf pending :status) :active))
            (let ((reply (ok-reply req-id (service-seq kb)
                                   (list :attempt pending-aid
                                         :work-id (getf pending :work-id)
                                         :version (getf pending :version)
                                         :reused t))))
              (store-dedup-unlocked kb ctx req-id digest reply)
              (persist-state-unlocked kb)
              (return-from claim reply)))))
      (let* ((run-b (or (gethash run (service-run-budgets kb))
                        (let ((b (list :run-id run
                                       :max-calls (and (listp run-budget) (getf run-budget :calls))
                                       :max-usd (and (listp run-budget) (realp (getf run-budget :usd))
                                                     (coerce (getf run-budget :usd) 'double-float))
                                       :calls-used 0 :calls-reserved 0
                                       :usd-used 0.0d0 :usd-reserved 0.0d0)))
                          (setf (gethash run (service-run-budgets kb)) b)
                          b)))
             (req-calls (or (and (listp budget) (getf budget :reserve-calls)) 1))
             (req-usd (if (and (listp budget) (realp (getf budget :reserve-usd)))
                          (coerce (getf budget :reserve-usd) 'double-float)
                          0.0d0)))
        (when (and (getf run-b :max-calls)
                   (> (+ (getf run-b :calls-used) (getf run-b :calls-reserved) req-calls)
                      (getf run-b :max-calls)))
          (return-from claim (error-reply req-id :limit (format nil "Run ~a call budget exhausted." run))))
        (when (and (getf run-b :max-usd)
                   (> (+ (getf run-b :usd-used) (getf run-b :usd-reserved) req-usd)
                      (+ (getf run-b :max-usd) 1.0d-12)))
          (return-from claim (error-reply req-id :limit (format nil "Run ~a USD budget exhausted." run))))
        (when (gethash att-id (service-attempts kb))
          (return-from claim (error-reply req-id :conflict (format nil "Attempt ID ~a already exists." att-id))))
        (incf (getf run-b :calls-reserved) req-calls)
        (incf (getf run-b :usd-reserved) req-usd)
        (let* ((ev (append-event-unlocked kb :claim ctx
                                          (list :work-id work-id :attempt att-id :run run :status :active)))
               (att (list :id att-id
                          :work-id work-id
                          :run-id run
                          :owner (getf ctx :actor)
                          :project (getf ctx :project)
                          :domain (service-domain kb)
                          :visibility (or (getf ctx :visibility) :project)
                          :provider-disclosable (not (null (getf ctx :provider-disclosable)))
                          :role role
                          :input-digest (or input-digest "")
                          :check (or check "")
                          :exclusive (not (null exclusive))
                          :replicate (not (null replicate))
                          :version 1
                          :status :active
                          :reserved-calls req-calls
                          :reserved-usd req-usd
                          :used-calls 0
                          :used-usd 0.0d0
                          :result nil
                          :hypothesis-truth :open
                          :started-at (getf ev :at)
                          :updated-at (getf ev :at)
                          :seq (getf ev :seq))))
          (setf (gethash att-id (service-attempts kb)) att)
          (when (and exclusive (not replicate))
            (setf (gethash work-id (service-work-owners kb)) att-id))
          (when (and (plusp (length input-digest)) (plusp (length check)))
            (setf (gethash (format nil "~a|~a" input-digest check) (service-pending-digests kb)) att-id))
          (let ((reply (ok-reply req-id (getf ev :seq)
                                 (list :attempt att-id :work-id work-id :version 1 :reused nil))))
            (store-dedup-unlocked kb ctx req-id digest reply)
            (persist-state-unlocked kb)
            reply))))))

(defun report (kb ctx &key request attempt expected-version (status :completed)
                           (hypothesis-truth "open") (calls 0) (usd 0.0d0) (summary ""))
  "Report completion/status for an active attempt with optimistic concurrency (:expected-version)."
  (let* ((req-id (or request (format nil "rep-~a-~d" attempt (get-universal-time))))
         (status-kw (if (keywordp status) status
                        (intern (string-upcase (princ-to-string status)) :keyword)))
         (used-usd (if (realp usd) (coerce usd 'double-float) 0.0d0))
         (data (list :attempt attempt :expected-version expected-version :status status-kw
                     :hypothesis-truth hypothesis-truth :calls calls :usd used-usd :summary summary))
         (digest (cl-ag:canonical-sexp-digest data)))
    (unless (and (stringp attempt) (integerp expected-version))
      (return-from report (error-reply req-id :invalid "report requires :attempt and integer :expected-version.")))
    (bt:with-lock-held ((service-lock kb))
      (multiple-value-bind (st cached) (check-dedup-unlocked kb ctx req-id digest)
        (when (eq st :replay) (return-from report cached))
        (when (eq st :conflict)
          (return-from report (error-reply req-id :conflict "Request ID reused with different payload."))))
      (let ((att (gethash attempt (service-attempts kb))))
        (unless (and att (item-visible-p att ctx))
          (return-from report (error-reply req-id :invalid "Unknown or inaccessible attempt.")))
        (unless (eq (getf att :status) :active)
          (return-from report
            (error-reply req-id :conflict
                         (format nil "Attempt ~a is no longer active (status ~a)." attempt (getf att :status)))))
        (unless (= (getf att :version) expected-version)
          (return-from report
            (error-reply req-id :conflict
                         (format nil "Stale completion for ~a: expected version ~d, current ~d."
                                 attempt expected-version (getf att :version)))))
        (let ((run-b (gethash (getf att :run-id) (service-run-budgets kb)))
              (res-c (getf att :reserved-calls))
              (res-u (getf att :reserved-usd)))
          (when run-b
            (decf (getf run-b :calls-reserved) res-c)
            (decf (getf run-b :usd-reserved) res-u)
            (incf (getf run-b :calls-used) (if (eq status-kw :unknown) res-c (max calls 0)))
            (incf (getf run-b :usd-used) (if (eq status-kw :unknown) res-u used-usd))))
        (setf (getf att :status) status-kw
              (getf att :version) (1+ (getf att :version))
              (getf att :hypothesis-truth) hypothesis-truth
              (getf att :used-calls) calls
              (getf att :used-usd) used-usd
              (getf att :result) summary
              (getf att :updated-at) (cl-ag::iso-timestamp))
        (when (and (not (eq status-kw :completed))
                   (equal (gethash (getf att :work-id) (service-work-owners kb)) attempt))
          (remhash (getf att :work-id) (service-work-owners kb)))
        (let ((dk (format nil "~a|~a" (getf att :input-digest) (getf att :check))))
          (when (equal (gethash dk (service-pending-digests kb)) attempt)
            (remhash dk (service-pending-digests kb))))
        (let* ((ev (append-event-unlocked kb :report ctx
                                          (list :attempt attempt :work-id (getf att :work-id)
                                                :status status-kw :hypothesis-truth hypothesis-truth)))
               (reply (ok-reply req-id (getf ev :seq)
                                (list :attempt attempt
                                      :version (getf att :version)
                                      :status status-kw
                                      :hypothesis-truth hypothesis-truth))))
          (store-dedup-unlocked kb ctx req-id digest reply)
          (persist-state-unlocked kb)
          reply)))))

(defun status (kb ctx &key request)
  "Return consistent status snapshot at current seq as pure S-expression."
  (bt:with-lock-held ((service-lock kb))
    (let ((attempts-list nil)
          (visible-claims 0)
          (visible-disputes 0))
      (maphash (lambda (cid c)
                 (declare (ignore cid))
                 (when (and (not (getf c :retracted-p)) (item-visible-p c ctx))
                   (incf visible-claims)))
               (service-claims kb))
      (maphash (lambda (wid w)
                 (declare (ignore wid))
                 (when (item-visible-p w ctx)
                   (incf visible-disputes)))
               (service-disputes kb))
      (maphash (lambda (aid att)
                 (declare (ignore aid))
                 (when (item-visible-p att ctx)
                   (push (list :attempt (getf att :id)
                               :work-id (getf att :work-id)
                               :owner (getf att :owner)
                               :role (getf att :role)
                               :status (getf att :status)
                               :hypothesis-truth (or (getf att :hypothesis-truth) "open")
                               :check (or (getf att :check) "")
                               :version (getf att :version)
                               :updated-at (getf att :updated-at))
                         attempts-list)))
               (service-attempts kb))
      (setf attempts-list (sort attempts-list #'string< :key (lambda (x) (getf x :attempt))))
      (ok-reply request (service-seq kb)
                (list :seq (service-seq kb)
                      :domain (service-domain kb)
                      :claims-count visible-claims
                      :disputes-count visible-disputes
                      :attempts attempts-list)))))

;;; ----------------------------------------------------------------------------
;;; Pure S-expression request dispatcher (internal & kb.sock wire protocol)
;;; ----------------------------------------------------------------------------

(defun handle-request (kb req-or-sexp ctx)
  "Dispatch one v1 KB S-expression request (plist or S-expression string) under CTX.
Returns a pure S-expression reply plist."
  (handler-case
      (let ((req (if (stringp req-or-sexp)
                     (cl-ag:parse-bounded-sexp req-or-sexp)
                     req-or-sexp)))
        (maybe-refresh-from-vg kb)
        (unless (and (listp req) (cl-ag::keyword-plist-p req))
          (return-from handle-request (error-reply "" :invalid "Request must be a keyword plist S-expression.")))
        (let ((op (getf req :op))
              (req-id (getf req :request))
              (data (getf req :data)))
          (unless (eql (getf req :v) 1)
            (return-from handle-request
              (error-reply req-id :unsupported (format nil "Unsupported protocol version ~s." (getf req :v)))))
          ;; Reject caller-supplied trust labels on envelope
          (dolist (kw '(:actor :project :visibility :origin :standing))
            (when (member kw req)
              (return-from handle-request
                (error-reply req-id :invalid (format nil "Caller-supplied trust label ~s is forbidden." kw)))))
          (case op
            (:observe
             (observe kb ctx :request req-id
                      :attempt (getf data :attempt)
                      :subject (getf data :subject)
                      :predicate (getf data :predicate)
                      :object (getf data :object)
                      :source (getf data :source)
                      :revision (getf data :revision)
                      :environment (getf data :environment)
                      :at (getf data :at)
                      :extra-fields (loop for (k v) on data by #'cddr
                                          unless (member k '(:attempt :subject :predicate :object :source :revision :environment :at))
                                            append (list k v))))
            (:retract
             (retract kb ctx :request req-id :claim (getf data :claim) :reason (or (getf data :reason) "retracted")))
            (:lookup
             (lookup kb ctx :request req-id
                     :subject (getf data :subject)
                     :predicate (getf data :predicate)
                     :object (getf data :object)
                     :project (getf data :project)
                     :revision (getf data :revision)
                     :environment (getf data :environment)
                     :include-retracted (getf data :include-retracted)
                     :for-provider (getf data :for-provider)
                     :limit (or (getf data :limit) 50)))
            (:explain
             (explain kb ctx :request req-id :claim (getf data :claim) :expand (getf data :expand)))
            (:changes
             (changes kb ctx :request req-id :since (or (getf data :since) 0)
                      :limit (or (getf data :limit) 100)
                      :for-provider (getf data :for-provider)))
            (:propose
             (propose kb ctx :request req-id
                      :kind (or (getf data :kind) :rule)
                      :payload (getf data :payload)
                      :scope (getf data :scope)
                      :rationale (or (getf data :rationale) "")))
            (:claim
             (claim kb ctx :request req-id
                    :work-id (getf data :work-id)
                    :attempt (getf data :attempt)
                    :run (or (getf data :run) "run-default")
                    :exclusive (if (member :exclusive data) (getf data :exclusive) t)
                    :replicate (getf data :replicate)
                    :input-digest (or (getf data :input-digest) "")
                    :check (or (getf data :check) "")
                    :role (or (getf data :role) "investigator")
                    :budget (getf data :budget)
                    :run-budget (getf data :run-budget)))
            (:report
             (report kb ctx :request req-id
                     :attempt (getf data :attempt)
                     :expected-version (getf data :expected-version)
                     :status (or (getf data :status) :completed)
                     :hypothesis-truth (or (getf data :hypothesis-truth) "open")
                     :calls (or (getf data :calls) 0)
                     :usd (or (getf data :usd) 0.0d0)
                     :summary (or (getf data :summary) "")))
            (:status
             (status kb ctx :request req-id))
            (:sync
             (let ((res (sync-with-hub kb :full-resync (not (null (getf data :full-resync))))))
               (ok-reply req-id (service-seq kb) res)))
            (:backup
             (backup-snapshot-op kb req-id (getf data :backup-dir)))
            (otherwise
             (error-reply req-id :unsupported (format nil "Unknown KB operation ~s." op))))))
    (cl-ag:contract-error (c)
      (error-reply "" (cl-ag::contract-error-code c) (princ-to-string c)))
    (error (c)
      (error-reply "" :invalid (princ-to-string c)))))

;;; ----------------------------------------------------------------------------
;;; Thin external JSON edge adapter (ONLY for external protocols like ACP!)
;;; ----------------------------------------------------------------------------

(defun json-key->wire-kw (key)
  (let* ((kebab (re:regex-replace-all "([a-z0-9])([A-Z])" key "\\1-\\2"))
         (clean (substitute #\- #\_ (string-downcase kebab))))
    (cl-ag::lookup-wire-keyword clean)))

(defun wire-kw->json-key (kw)
  (let* ((parts (uiop:split-string (string-downcase (symbol-name kw)) :separator '(#\-))))
    (if (<= (length parts) 1)
        (first parts)
        (apply #'concatenate 'string
               (first parts)
               (mapcar #'string-capitalize (rest parts))))))

(defun json-value->sexp (val)
  (cond
    ((hash-table-p val)
     (let ((out nil))
       (maphash (lambda (k v)
                  (setf out (append out (list (json-key->wire-kw k) (json-value->sexp v)))))
                val)
       out))
    ((and (vectorp val) (not (stringp val)))
     (loop for elem across val collect (json-value->sexp elem)))
    ((eq val 'null) nil)
    (t val)))

(defun sexp-value->json (val)
  (cond
    ((eq val t) t)
    ((null val) nil)
    ((keywordp val) (string-downcase (symbol-name val)))
    ((and (consp val) (cl-ag::keyword-plist-p val))
     (let ((ht (make-hash-table :test #'equal)))
       (loop for (k v) on val by #'cddr
             do (setf (gethash (wire-kw->json-key k) ht)
                      (if (member k '(:claims :premises :disputes :events :attempts))
                          (coerce (mapcar #'sexp-value->json v) 'vector)
                          (sexp-value->json v))))
       ht))
    ((consp val)
     (coerce (mapcar #'sexp-value->json val) 'vector))
    (t val)))

(defun user-kb-store-dir ()
  "Return the shared user-level durable KB store directory under XDG_STATE_HOME/cl-ag/kb."
  (let ((base (or (posix:getenv "XDG_STATE_HOME")
                  (format nil "~a/.local/state" (or (posix:getenv "HOME") "/tmp")))))
    (format nil "~a/cl-ag/kb" (string-right-trim "/" base))))

(defun user-kb-socket-path ()
  "Return the shared user-level KB Unix domain socket path under XDG_STATE_HOME/cl-ag/kb.sock."
  (let ((base (or (posix:getenv "XDG_STATE_HOME")
                  (format nil "~a/.local/state" (or (posix:getenv "HOME") "/tmp")))))
    (format nil "~a/cl-ag/kb.sock" (string-right-trim "/" base))))

(defun service-domain-of (kb-or-socket)
  "Return the domain name of KB-OR-SOCKET (a SERVICE struct or socket path string)."
  (if (typep kb-or-socket 'service)
      (service-domain kb-or-socket)
      "default"))

(defun handle-json-request (kb-or-socket req-or-json ctx)
  "External JSON edge adapter for ACP / non-Lisp JSON callers ONLY.
Accepts an in-process SERVICE or a Unix socket path string, routing through CLIENT-REQUEST."
  (handler-case
      (let* ((obj (if (stringp req-or-json)
                      (cl-ag:parse-bounded-json req-or-json)
                      req-or-json))
             (sexp-req (json-value->sexp obj)))
        ;; Convert :op string to keyword for internal sexp dispatch
        (when (stringp (getf sexp-req :op))
          (setf (getf sexp-req :op) (json-key->wire-kw (getf sexp-req :op))))
        (sexp-value->json (client-request kb-or-socket sexp-req ctx)))
    (cl-ag:contract-error (c)
      (sexp-value->json (error-reply "" (cl-ag::contract-error-code c) (princ-to-string c))))
    (error (c)
      (sexp-value->json (error-reply "" :invalid (princ-to-string c))))))

;;; ----------------------------------------------------------------------------
;;; Private Unix domain socket speaking pure line-delimited S-expressions
;;; (Readable natively by Common Lisp, Guile Scheme, and Emacs Lisp!)
;;; ----------------------------------------------------------------------------

(defun start-socket-server (kb &key socket-path default-context)
  "Start a private line-delimited S-expression Unix domain socket listener for KB."
  (let* ((path (or socket-path (default-socket-path (service-store-dir kb))))
         (ctx (or default-context
                  (make-client-context :domain (service-domain kb)
                                       :allowed-projects '(:all)
                                       :visibility :domain
                                       :provider-disclosable t)))
         (listener (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
    (when (probe-file path) (delete-file path))
    (sb-bsd-sockets:socket-bind listener path)
    (ignore-errors (posix:chmod path #o600))
    (sb-bsd-sockets:socket-listen listener 16)
    (setf (service-socket-path kb) path
          (service-listener kb) listener
          (service-running-p kb) t)
    (setf (service-server-thread kb)
          (bt:make-thread
           (lambda ()
             (loop while (service-running-p kb)
                   do (let ((sock (handler-case (sb-bsd-sockets:socket-accept listener)
                                    (error () nil))))
                        (when sock
                          (bt:make-thread
                           (lambda ()
                             (let ((stream (cl-ag::socket-stream sock)))
                               (unwind-protect
                                    (loop for line = (ignore-errors (read-line stream nil :eof))
                                          until (or (null line) (eq line :eof))
                                          when (plusp (length (string-trim '(#\Space #\Tab #\Return) line)))
                                            do (let ((reply (handle-request kb line ctx)))
                                                 (cl-ag:write-sexp reply stream)
                                                 (terpri stream)
                                                 (finish-output stream)))
                                 (ignore-errors (close stream))
                                 (ignore-errors (sb-bsd-sockets:socket-close sock)))))
                           :name "cl-ag-kb-client")))))
           :name "cl-ag-kb-server"))
    path))

(defun socket-call (socket-path request-sexp)
  "Send one pure S-expression request over KB Unix socket at SOCKET-PATH and return the parsed S-expression reply."
  (let ((sock (make-instance 'sb-bsd-sockets:local-socket :type :stream))
        (req-id (and (listp request-sexp) (getf request-sexp :request))))
    (handler-case
        (progn
          (sb-bsd-sockets:socket-connect sock socket-path)
          (let ((stream (cl-ag::socket-stream sock)))
            (unwind-protect
                 (progn
                   (cl-ag:write-sexp request-sexp stream)
                   (terpri stream)
                   (finish-output stream)
                   (let ((line (read-line stream nil nil)))
                     (if line
                         (cl-ag:parse-bounded-sexp line)
                         (error-reply req-id :unavailable "KB closed connection."))))
              (ignore-errors (close stream))
              (ignore-errors (sb-bsd-sockets:socket-close sock)))))
      (error ()
        (ignore-errors (sb-bsd-sockets:socket-close sock))
        (error-reply req-id :unavailable "KB service offline.")))))

;;; ----------------------------------------------------------------------------
;;; Offline client queue (pure S-expressions persisted to disk)
;;; ----------------------------------------------------------------------------

(defstruct (offline-queue (:conc-name queue-))
  "Local durable S-expression queue for observations when KB is offline."
  (path "" :type string)
  (lock (bt:make-lock "cl-ag-kb-offline-queue"))
  (pending nil :type list)
  (stale-p nil :type boolean)
  (last-known-seq 0 :type integer))

(defun open-offline-queue (path)
  "Open or load a local offline S-expression queue at PATH."
  (let ((q (make-offline-queue :path (namestring path))))
    (when (probe-file path)
      (let ((data (ignore-errors
                    (with-open-file (in path :direction :input :external-format :utf-8)
                      (let ((*read-eval* nil)) (read in))))))
        (when (listp data)
          (setf (queue-pending q) (getf data :pending)
                (queue-stale-p q) (not (null (getf data :stale-p)))
                (queue-last-known-seq q) (or (getf data :last-known-seq) 0)))))
    q))

(defun queue-persist-unlocked (q)
  (ensure-directories-exist (queue-path q))
  (with-open-file (out (queue-path q) :direction :output :if-exists :supersede :external-format :utf-8)
    (with-standard-io-syntax
      (prin1 (list :pending (queue-pending q)
                   :stale-p (queue-stale-p q)
                   :last-known-seq (queue-last-known-seq q))
             out)
      (terpri out))))

(defun client-request (kb-or-socket-or-nil req-sexp ctx &key offline-queue)
  "Submit pure S-expression REQ-SEXP to KB (in-process SERVICE, socket path, or NIL when offline)."
  (let* ((op (getf req-sexp :op))
         (req-id (getf req-sexp :request))
         (reply (cond
                  ((typep kb-or-socket-or-nil 'service)
                   (if (service-closed-p kb-or-socket-or-nil)
                       (error-reply req-id :unavailable "KB service closed.")
                       (handle-request kb-or-socket-or-nil req-sexp ctx)))
                  ((stringp kb-or-socket-or-nil)
                   (socket-call kb-or-socket-or-nil req-sexp))
                  (t
                   (error-reply req-id :unavailable "KB service offline.")))))
    (if (eq (getf (getf reply :error) :code) :unavailable)
        (progn
          (when offline-queue
            (bt:with-lock-held ((queue-lock offline-queue))
              (setf (queue-stale-p offline-queue) t)
              (when (eq op :observe)
                (setf (queue-pending offline-queue)
                      (append (queue-pending offline-queue) (list (copy-tree req-sexp)))))
              (queue-persist-unlocked offline-queue)))
          (if (and offline-queue (eq op :observe))
              (list :v 1 :request (or req-id "") :queued t :stale t
                    :data (list :queued-count (length (queue-pending offline-queue))))
              (list :v 1 :request (or req-id "") :stale t
                    :error (list :code :unavailable
                                 :message "KB offline; stale view cannot assign new shared work."))))
        (progn
          (when (and offline-queue (integerp (getf reply :revision)))
            (bt:with-lock-held ((queue-lock offline-queue))
              (setf (queue-last-known-seq offline-queue) (getf reply :revision))))
          reply))))

(defun flush-offline-queue (offline-queue kb-or-socket ctx)
  "Replay queued S-expression observations in FIFO order once KB is online."
  (bt:with-lock-held ((queue-lock offline-queue))
    (let ((remaining nil)
          (replayed 0))
      (dolist (req (queue-pending offline-queue))
        (let ((rep (if (typep kb-or-socket 'service)
                       (handle-request kb-or-socket req ctx)
                       (socket-call kb-or-socket req))))
          (if (eq (getf (getf rep :error) :code) :unavailable)
              (push req remaining)
              (incf replayed))))
      (setf (queue-pending offline-queue) (nreverse remaining)
            (queue-stale-p offline-queue) (not (null remaining)))
      (queue-persist-unlocked offline-queue)
      replayed)))

;;; ----------------------------------------------------------------------------
;;; Thin compatibility wrappers in :CL-AG delegating to KB: namespace
;;; ----------------------------------------------------------------------------

(in-package #:cl-ag)

(defun open-kb-service (store-dir &key (domain "default") (max-history 10000) (use-vg t))
  (kb:open-service store-dir :domain domain :max-history max-history :use-vg use-vg))

(defun close-kb-service (kb)
  (kb:close-service kb))

(defun kb-backup (kb backup-dir)
  (kb:backup kb backup-dir))

(defun kb-restore (backup-dir target-dir &key (domain "default") (use-vg t))
  (kb:restore backup-dir target-dir :domain domain :use-vg use-vg))

(defun make-client-context (&rest args)
  (apply #'kb:make-client-context args))

(defun kb-handle-request (kb req ctx)
  "Dispatch REQ: pure S-expression plist/string goes directly to KB:HANDLE-REQUEST;
external JSON hash-table/string goes through KB:HANDLE-JSON-REQUEST."
  (if (or (hash-table-p req)
          (and (stringp req)
               (let ((trimmed (string-left-trim '(#\Space #\Tab #\Newline #\Return) req)))
                 (and (plusp (length trimmed)) (char= (char trimmed 0) #\{)))))
      (kb:handle-json-request kb req ctx)
      (kb:handle-request kb req ctx)))

(defun start-kb-socket-server (kb &key socket-path default-context)
  (kb:start-socket-server kb :socket-path socket-path :default-context default-context))

(defun kb-socket-call (socket-path req)
  (kb:socket-call socket-path req))

(defun open-kb-offline-queue (path)
  (kb:open-offline-queue path))

(defun kb-client-request (kb-or-socket req ctx &key offline-queue)
  (kb:client-request kb-or-socket req ctx :offline-queue offline-queue))

(defun kb-flush-offline-queue (oq kb-or-socket ctx)
  (kb:flush-offline-queue oq kb-or-socket ctx))
